"""Tests for openclaw-guard."""
import unittest, json, hashlib
from openclaw_guard.masking import mask_body, mask_dict
from openclaw_guard.permissions import check_permission
from openclaw_guard.config import hash_token

ROLES = {
    "admin": {"permissions": ["*"]},
    "user": {"permissions": ["chat", "tools", "skills", "cron.read"],
             "mask_fields": ["api_key", "token", "secret", "password"]},
    "guest": {"permissions": ["chat"]},
}

class TestPermissions(unittest.TestCase):
    def test_admin_wildcard(self):
        self.assertTrue(check_permission(ROLES, "admin", "/config/secrets"))
        self.assertTrue(check_permission(ROLES, "admin", "/anything"))

    def test_user_allowed(self):
        self.assertTrue(check_permission(ROLES, "user", "/chat/send"))
        self.assertTrue(check_permission(ROLES, "user", "/tools/list"))
        self.assertTrue(check_permission(ROLES, "user", "/skills/weather"))

    def test_user_denied(self):
        self.assertFalse(check_permission(ROLES, "user", "/config/secrets"))

    def test_guest_limited(self):
        self.assertTrue(check_permission(ROLES, "guest", "/chat/send"))
        self.assertFalse(check_permission(ROLES, "guest", "/tools/list"))
        self.assertFalse(check_permission(ROLES, "guest", "/config/anything"))

    def test_unknown_role(self):
        self.assertFalse(check_permission(ROLES, "nobody", "/chat"))

class TestMasking(unittest.TestCase):
    def test_mask_sensitive(self):
        data = {"openai_api_key": "sk-abc123xyz", "name": "test"}
        result = mask_dict(data, ["api_key"])
        self.assertNotEqual(result["openai_api_key"], "sk-abc123xyz")
        self.assertIn("*", result["openai_api_key"])
        self.assertEqual(result["name"], "test")

    def test_mask_nested(self):
        data = {"config": {"secret_token": "tok-999888", "label": "ok"}}
        result = mask_dict(data, ["token", "secret"])
        self.assertIn("*", result["config"]["secret_token"])
        self.assertEqual(result["config"]["label"], "ok")

    def test_mask_body_json(self):
        body = json.dumps({"password": "hunter2", "user": "bob"}).encode()
        result = mask_body(body, ["password"])
        parsed = json.loads(result)
        self.assertIn("*", parsed["password"])
        self.assertEqual(parsed["user"], "bob")

    def test_mask_body_non_json(self):
        body = b"not json"
        self.assertEqual(mask_body(body, ["password"]), body)

    def test_no_fields(self):
        body = json.dumps({"secret": "x"}).encode()
        self.assertEqual(mask_body(body, []), body)

class TestTokenHash(unittest.TestCase):
    def test_hash_deterministic(self):
        self.assertEqual(hash_token("test"), hash_token("test"))

    def test_hash_different(self):
        self.assertNotEqual(hash_token("a"), hash_token("b"))

    def test_hash_is_sha256(self):
        expected = hashlib.sha256(b"hello").hexdigest()
        self.assertEqual(hash_token("hello"), expected)

if __name__ == "__main__":
    unittest.main()


class TestPathSafety(unittest.TestCase):
    """Regression tests for RBAC bypass via path tricks (found in a 2026-12 review)."""

    def test_dotdot_rejected(self):
        self.assertFalse(check_permission(ROLES, "guest", "/chat/../config"))
        self.assertFalse(check_permission(ROLES, "admin", "/chat/../config"))

    def test_encoded_dotdot_rejected(self):
        self.assertFalse(check_permission(ROLES, "guest", "/chat/%2e%2e/config"))
        self.assertFalse(check_permission(ROLES, "guest", "/chat/%252e%252e/config"))

    def test_backslash_and_absolute_form_rejected(self):
        self.assertFalse(check_permission(ROLES, "guest", "/chat\\..\\config"))
        self.assertFalse(check_permission(ROLES, "guest", "http://evil/config"))

    def test_leading_double_slash_rejected(self):
        self.assertFalse(check_permission(ROLES, "guest", "//config"))
        self.assertFalse(check_permission(ROLES, "admin", "//chat/send"))

    def test_query_ignored_for_category(self):
        self.assertTrue(check_permission(ROLES, "guest", "/chat/send?x=/config"))

    def test_root_denied_for_non_admin(self):
        self.assertFalse(check_permission(ROLES, "guest", "/"))


class TestWebSocketGrant(unittest.TestCase):
    def test_only_wildcard_or_explicit(self):
        from openclaw_guard.permissions import can_websocket
        roles = dict(ROLES, ops={"permissions": ["chat", "websocket"]})
        self.assertTrue(can_websocket(roles, "admin"))
        self.assertTrue(can_websocket(roles, "ops"))
        self.assertFalse(can_websocket(roles, "user"))
        self.assertFalse(can_websocket(roles, "guest"))


class TestRequestParsing(unittest.TestCase):
    def test_duplicate_content_length_rejected(self):
        from openclaw_guard.proxy import _parse_headers, BadRequest
        with self.assertRaises(BadRequest):
            _parse_headers(b"POST /chat HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 5")

    def test_obs_fold_rejected(self):
        from openclaw_guard.proxy import _parse_headers, BadRequest
        with self.assertRaises(BadRequest):
            _parse_headers(b"GET /chat HTTP/1.1\r\nX-A: 1\r\n continued")

    def test_extra_bytes_after_body_rejected(self):
        import asyncio
        from openclaw_guard.proxy import _read_body, BadRequest
        with self.assertRaises(BadRequest):
            asyncio.run(_read_body(None, {"content-length": "0"}, b"GET /config HTTP/1.1\r\n\r\n"))

    def test_chunked_rejected(self):
        import asyncio
        from openclaw_guard.proxy import _read_body, BadRequest
        with self.assertRaises(BadRequest):
            asyncio.run(_read_body(None, {"transfer-encoding": "chunked"}, b""))
