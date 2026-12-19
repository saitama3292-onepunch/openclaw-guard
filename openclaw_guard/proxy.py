"""Async RBAC proxy with HTTP + WebSocket support."""
import asyncio, json, urllib.parse, struct, hashlib, base64, os
from openclaw_guard.config import load_config, hash_token
from openclaw_guard.audit import AuditLog
from openclaw_guard.masking import mask_body
from openclaw_guard.permissions import check_permission, can_websocket, normalize_path

MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
HEADER_TIMEOUT = 10.0
UPSTREAM_TIMEOUT = 120.0
# Hop-by-hop headers are not forwarded; the proxy sets its own framing.
_HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer",
        "transfer-encoding", "upgrade", "content-length", "x-guard-token"}


class BadRequest(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg

_cfg = None
_audit = None

def _auth(headers):
    token = headers.get("x-guard-token", "")
    if not token:
        return None
    th = hash_token(token)
    return _cfg["_user_index"].get(th)

def _get_mask_fields(role_name):
    return _cfg.get("roles", {}).get(role_name, {}).get("mask_fields", [])

def _parse_headers(raw):
    """Strict request-head parser. Anything ambiguous is rejected, because an
    upstream that reads it differently is how requests get smuggled past the check."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise BadRequest(400, "Non-ASCII request head")
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[2] not in ("HTTP/1.1", "HTTP/1.0"):
        raise BadRequest(400, "Malformed request line")
    method, path, version = parts
    if not method.isalpha() or not method.isupper():
        raise BadRequest(400, "Malformed method")
    headers = {}
    for line in lines[1:]:
        if not line:
            continue
        if line[0] in " \t" or ":" not in line:
            raise BadRequest(400, "Malformed header line")
        k, v = line.split(":", 1)
        k = k.strip().lower()
        if not k or k != k.strip() or " " in k:
            raise BadRequest(400, "Malformed header name")
        if k in headers:
            if k in ("content-length", "transfer-encoding", "host", "x-guard-token"):
                raise BadRequest(400, f"Duplicate {k} header")
            headers[k] += ", " + v.strip()
        else:
            headers[k] = v.strip()
    return method, path, version, headers

async def _read_until(reader, sep=b"\r\n\r\n", limit=MAX_HEADER_BYTES):
    buf = bytearray()
    while sep not in buf:
        if len(buf) > limit:
            raise BadRequest(431, "Request header too large")
        chunk = await reader.read(4096)
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


async def _read_head(reader):
    try:
        return await asyncio.wait_for(_read_until(reader), HEADER_TIMEOUT)
    except asyncio.TimeoutError:
        raise BadRequest(408, "Request header timeout")


async def _read_body(reader, headers, already):
    """Exactly one request per connection. Chunked bodies are refused rather than
    re-framed; bytes beyond Content-Length (a pipelined or smuggled request) are refused."""
    if "transfer-encoding" in headers:
        raise BadRequest(411, "Transfer-Encoding not supported; send Content-Length")
    cl = headers.get("content-length", "0")
    if not cl.isdigit():
        raise BadRequest(400, "Invalid Content-Length")
    n = int(cl)
    if n > MAX_BODY_BYTES:
        raise BadRequest(413, "Body too large")
    if len(already) > n:
        raise BadRequest(400, "Extra bytes after body (pipelining not supported)")
    body = bytearray(already)
    try:
        while len(body) < n:
            chunk = await asyncio.wait_for(reader.read(min(65536, n - len(body))), HEADER_TIMEOUT)
            if not chunk:
                raise BadRequest(400, "Body shorter than Content-Length")
            body += chunk
    except asyncio.TimeoutError:
        raise BadRequest(408, "Body timeout")
    return bytes(body)

async def _forward_bytes(reader, writer):
    try:
        while True:
            data = await reader.read(8192)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass

def _err_response(code, msg):
    body = json.dumps({"error": msg}).encode()
    return (f"HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body

def _whoami_response(user):
    body = json.dumps({"name": user["name"], "role": user["role"]}).encode()
    return (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body

async def _handle_websocket(client_r, client_w, path, headers, user):
    """Proxy WebSocket: upgrade with upstream, then bidirectional forward."""
    up = urllib.parse.urlparse(_cfg["gateway"]["upstream"])
    up_host = up.hostname
    up_port = up.port or 80

    try:
        up_r, up_w = await asyncio.open_connection(up_host, up_port)
    except Exception as e:
        client_w.write(_err_response(502, "Upstream connect failed"))
        await client_w.drain()
        return

    # Forward the original upgrade request to upstream (strip guard token)
    fwd_lines = [f"GET {path} HTTP/1.1"]
    for k, v in headers.items():
        if k in ("x-guard-token", "content-length", "transfer-encoding"):
            continue
        fwd_lines.append(f"{k}: {v}")
    fwd_lines.append("")
    fwd_lines.append("")
    up_w.write("\r\n".join(fwd_lines).encode())
    await up_w.drain()

    # Read upstream response and forward to client
    up_resp = await _read_until(up_r)
    client_w.write(up_resp)
    await client_w.drain()

    # Check if upgrade was accepted
    status = up_resp.split(b"\r\n", 1)[0].split(b" ")
    if len(status) < 2 or status[1] != b"101":
        _audit.log(user["name"], "WS", path, "upstream_rejected")
        return

    _audit.log(user["name"], "WS", path, "ok")

    # Bidirectional forward
    t1 = asyncio.create_task(_forward_bytes(client_r, up_w))
    t2 = asyncio.create_task(_forward_bytes(up_r, client_w))
    await asyncio.gather(t1, t2, return_exceptions=True)

async def _handle_http(client_w, method, path, version, headers, body, user):
    """Proxy regular HTTP request."""
    up = urllib.parse.urlparse(_cfg["gateway"]["upstream"])
    up_host = up.hostname
    up_port = up.port or 80

    try:
        up_r, up_w = await asyncio.open_connection(up_host, up_port)
    except Exception as e:
        client_w.write(_err_response(502, "Upstream connect failed"))
        await client_w.drain()
        return

    # Build forwarded request
    mask_fields = _get_mask_fields(user["role"])
    fwd_lines = [f"{method} {path} HTTP/1.1"]
    for k, v in headers.items():
        if k in _HOP:
            continue
        if k == "host":
            v = f"{up_host}:{up_port}"
        if k == "accept-encoding" and mask_fields:
            continue  # masking needs an uncompressed body
        fwd_lines.append(f"{k}: {v}")
    fwd_lines.append(f"Content-Length: {len(body)}")
    fwd_lines.append("Connection: close")  # one request per upstream connection
    fwd_req = "\r\n".join(fwd_lines).encode() + b"\r\n\r\n" + body

    up_w.write(fwd_req)
    await up_w.drain()

    # Upstream was told Connection: close, so the response ends at EOF.
    resp = bytearray()
    try:
        while len(resp) <= MAX_RESPONSE_BYTES:
            chunk = await asyncio.wait_for(up_r.read(65536), UPSTREAM_TIMEOUT)
            if not chunk:
                break
            resp += chunk
    except asyncio.TimeoutError:
        client_w.write(_err_response(504, "Upstream timeout"))
        await client_w.drain()
        up_w.close()
        return
    resp = bytes(resp)
    hdr_lc = resp.split(b"\r\n\r\n", 1)[0].lower()
    if mask_fields and (b"\r\ncontent-encoding:" in hdr_lc or b"\r\ntransfer-encoding:" in hdr_lc):
        # Cannot inspect a compressed or chunked body: refuse rather than leak.
        _audit.log(user["name"], method, path, "denied", "unmaskable response")
        client_w.write(_err_response(502, "Upstream response could not be masked"))
        await client_w.drain()
        up_w.close()
        return

    # Mask sensitive fields for non-admin
    if mask_fields and b"\r\n\r\n" in resp:
        hdr_part, body_part = resp.split(b"\r\n\r\n", 1)
        body_part = mask_body(body_part, mask_fields)
        # Rewrite content-length
        hdr_lines = hdr_part.decode(errors="replace").split("\r\n")
        new_hdrs = []
        for h in hdr_lines:
            if h.lower().startswith("content-length:"):
                new_hdrs.append(f"Content-Length: {len(body_part)}")
            else:
                new_hdrs.append(h)
        resp = "\r\n".join(new_hdrs).encode() + b"\r\n\r\n" + body_part

    _audit.log(user["name"], method, path, "ok")
    client_w.write(resp)
    await client_w.drain()
    up_w.close()

async def _handle_client(reader, writer):
    try:
        raw = await _read_head(reader)
        if not raw:
            return
        if b"\r\n\r\n" not in raw:
            raise BadRequest(400, "Incomplete request head")
        header_part, rest = raw.split(b"\r\n\r\n", 1)
        method, path, version, headers = _parse_headers(header_part)

        # Auth
        user = _auth(headers)
        if not user:
            peer = writer.get_extra_info("peername")
            _audit.log("-", method, path, "unauthorized", str(peer[0]) if peer else "")
            writer.write(_err_response(401, "Unauthorized: provide X-Guard-Token header"))
            await writer.drain()
            return

        if normalize_path(path) is None:
            _audit.log(user["name"], method, path, "denied", "unsafe path")
            raise BadRequest(400, "Unsafe request path")
        body = await _read_body(reader, headers, rest)

        # /whoami
        if path == "/whoami":
            writer.write(_whoami_response(user))
            await writer.drain()
            return

        # Permission check
        if not check_permission(_cfg.get("roles", {}), user["role"], path):
            _audit.log(user["name"], method, path, "denied")
            writer.write(_err_response(403, f"Forbidden: role '{user['role']}' cannot access {path}"))
            await writer.drain()
            return

        # WebSocket upgrade?
        upgrade = headers.get("upgrade", "").lower()
        if upgrade == "websocket":
            if not can_websocket(_cfg.get("roles", {}), user["role"]):
                _audit.log(user["name"], "WS", path, "denied", "websocket not granted")
                writer.write(_err_response(403, f"Forbidden: role '{user['role']}' cannot open WebSocket"))
                await writer.drain()
                return
            if body:
                raise BadRequest(400, "Body on upgrade request")
            await _handle_websocket(reader, writer, path, headers, user)
        else:
            await _handle_http(writer, method, path, version, headers, body, user)

    except BadRequest as e:
        try:
            writer.write(_err_response(e.code, e.msg))
            await writer.drain()
        except Exception:
            pass
    except Exception:
        try:
            writer.write(_err_response(500, "Internal error"))
            await writer.drain()
        except Exception:
            pass
    finally:
        try:
            writer.close()
        except Exception:
            pass

async def _run(host, port):
    server = await asyncio.start_server(_handle_client, host, port)
    upstream = _cfg["gateway"]["upstream"]
    n = len(_cfg.get("users", []))
    audit_status = "on" if _audit.enabled else "off"
    print(f"openclaw-guard listening on {host}:{port} → {upstream}")
    print(f"  {n} users, audit={audit_status}, websocket=yes")
    async with server:
        await server.serve_forever()

def start_proxy(config_path, port_override=None):
    global _cfg, _audit
    _cfg = load_config(config_path)
    _audit = AuditLog(_cfg)
    host = _cfg["gateway"]["listen"]
    port = port_override or _cfg["gateway"]["port"]
    asyncio.run(_run(host, port))
