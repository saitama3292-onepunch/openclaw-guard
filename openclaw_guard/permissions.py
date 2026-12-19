"""RBAC permission checker."""
import posixpath
from urllib.parse import unquote, urlsplit

# URL prefix → permission category
PATH_MAP = {
    "chat": "chat", "api": "chat", "whoami": "chat",
    "tools": "tools", "skills": "skills",
    "cron": "cron.read", "config": "config",
    "sessions": "chat", "agents": "chat",
}


def normalize_path(path):
    """Return the canonical path the upstream will see, or None if it is unsafe.

    The check must run on the same path the upstream resolves; otherwise
    /chat/../config passes as "chat" and is served as /config.
    """
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return None  # absolute-form, '*' and '//host/...' (read as a host by URL parsers)
    raw = urlsplit(path).path
    decoded = unquote(raw)
    if unquote(decoded) != decoded:
        return None  # double encoding
    if "\\" in decoded or "\x00" in decoded or any(c < " " for c in decoded):
        return None
    segments = decoded.split("/")
    if ".." in segments or "." in segments:
        return None
    return posixpath.normpath(decoded)


def check_permission(roles, role_name, path):
    role = roles.get(role_name, {})
    perms = role.get("permissions", [])
    norm = normalize_path(path)
    if norm is None:
        return False
    if "*" in perms:
        return True
    parts = norm.strip("/").split("/")
    category = parts[0] if parts else ""
    needed = PATH_MAP.get(category, category)
    return bool(needed) and needed in perms


def can_websocket(roles, role_name):
    """WebSocket frames are forwarded without inspection, so opening one is
    equivalent to full gateway access. Only roles granted 'websocket' or '*'."""
    perms = roles.get(role_name, {}).get("permissions", [])
    return "*" in perms or "websocket" in perms
