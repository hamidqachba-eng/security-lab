import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from stack import ID_A, ID_B, TOKEN_A, TOKEN_B, Stack  # noqa: E402

SCRIPT = ROOT / "idor_scan.py"


class IdorScan(unittest.TestCase):
    def check(self, url, env=None, flags=("--i-have-permission",)):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder, "c.json")
            config.write_text(json.dumps({
                "url": url,
                "auth_header": "Authorization",
                "auth_format": "Bearer {token}",
                "resources": [{"name": "account", "path": "/resource/{id}",
                               "a_id": ID_A, "b_id": ID_B}],
                "check_anonymous": True,
            }))
            full_env = {**os.environ, "IDOR_A_TOKEN": TOKEN_A, "IDOR_B_TOKEN": TOKEN_B, **(env or {})}
            out = subprocess.run([sys.executable, str(SCRIPT), str(config), *flags],
                                 env=full_env, capture_output=True, text=True, timeout=30)
        return out.returncode, out.stdout + out.stderr

    def row(self, text):
        return next(line for line in text.splitlines() if line.startswith("| account |"))

    def test_vulnerable_api_is_flagged_leak(self):
        stack = Stack(vulnerable=True).start()
        try:
            code, text = self.check(stack.url)
        finally:
            stack.stop()
        self.assertEqual(code, 1)
        self.assertIn("| LEAK |", self.row(text))
        self.assertIn("account A can read account B's resource", self.row(text))
        self.assertIn("account B can read account A's resource", self.row(text))
        for secret in (TOKEN_A, TOKEN_B, "500", "900"):
            self.assertNotIn(secret, text)

    def test_fixed_api_passes(self):
        stack = Stack(vulnerable=False).start()
        try:
            code, text = self.check(stack.url)
        finally:
            stack.stop()
        self.assertEqual(code, 0, text)
        self.assertIn("| PASS |", self.row(text))

    def test_anonymous_access_is_flagged_leak_even_if_accounts_are_isolated(self):
        # Correctly separates A from B (so the cross-account check alone would PASS),
        # but also answers requests with no Authorization header at all: a visitor
        # with no login should never see it either, and the tool must still catch that.
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from stack import OWNER_OF_TOKEN, RESOURCES, free_port

        class HalfFixedHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                resource_id = self.path.removeprefix("/resource/")
                resource = RESOURCES.get(resource_id)
                if resource is None:
                    return self._send(404, {"error": "not found"})
                auth = self.headers.get("Authorization", "")
                token = auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else None
                if token is None:
                    return self._send(200, resource)  # the bug: no auth required at all
                if token not in OWNER_OF_TOKEN:
                    return self._send(401, {"error": "unauthorized"})
                if OWNER_OF_TOKEN[token] != resource["owner"]:
                    return self._send(403, {"error": "forbidden"})
                return self._send(200, resource)

            def _send(self, status, body):
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        port = free_port()
        server = HTTPServer(("127.0.0.1", port), HalfFixedHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code, text = self.check(f"http://127.0.0.1:{port}")
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(code, 1)
        self.assertIn("visitor with no login can read this resource", self.row(text))
        self.assertNotIn("account A can read account B's resource", self.row(text))

    def test_refuses_without_permission_flag(self):
        stack = Stack(vulnerable=True).start()
        try:
            code, text = self.check(stack.url, flags=())
        finally:
            stack.stop()
        self.assertEqual(code, 2)
        self.assertIn("--i-have-permission", text)

    def test_refuses_missing_tokens(self):
        stack = Stack(vulnerable=True).start()
        try:
            with tempfile.TemporaryDirectory() as folder:
                config = Path(folder, "c.json")
                config.write_text(json.dumps({
                    "url": stack.url, "resources": [
                        {"name": "account", "path": "/resource/{id}", "a_id": ID_A, "b_id": ID_B}]}))
                env = {k: v for k, v in os.environ.items() if not k.startswith("IDOR_")}
                out = subprocess.run([sys.executable, str(SCRIPT), str(config), "--i-have-permission"],
                                     env=env, capture_output=True, text=True, timeout=30)
        finally:
            stack.stop()
        self.assertEqual(out.returncode, 2)
        self.assertIn("missing environment variables", out.stdout + out.stderr)

    def test_same_token_for_both_accounts_is_refused(self):
        stack = Stack(vulnerable=True).start()
        try:
            code, text = self.check(stack.url, env={"IDOR_B_TOKEN": TOKEN_A})
        finally:
            stack.stop()
        self.assertEqual(code, 2)
        self.assertIn("must be different accounts", text)

    def test_bad_config_path_template_is_refused(self):
        stack = Stack(vulnerable=True).start()
        try:
            with tempfile.TemporaryDirectory() as folder:
                config = Path(folder, "c.json")
                config.write_text(json.dumps({
                    "url": stack.url,
                    "resources": [{"name": "account", "path": "/resource/no-placeholder",
                                   "a_id": ID_A, "b_id": ID_B}]}))
                env = {**os.environ, "IDOR_A_TOKEN": TOKEN_A, "IDOR_B_TOKEN": TOKEN_B}
                out = subprocess.run([sys.executable, str(SCRIPT), str(config), "--i-have-permission"],
                                     env=env, capture_output=True, text=True, timeout=30)
        finally:
            stack.stop()
        self.assertEqual(out.returncode, 2)
        self.assertIn("{id}", out.stdout + out.stderr)

    def test_control_gap_is_inconclusive_not_pass(self):
        # a_id points at an id that doesn't exist: the control check for account A must fail,
        # and the tool must say INCONCLUSIVE, never a silent PASS.
        stack = Stack(vulnerable=False).start()
        try:
            with tempfile.TemporaryDirectory() as folder:
                config = Path(folder, "c.json")
                config.write_text(json.dumps({
                    "url": stack.url,
                    "resources": [{"name": "account", "path": "/resource/{id}",
                                   "a_id": "99", "b_id": ID_B}]}))
                env = {**os.environ, "IDOR_A_TOKEN": TOKEN_A, "IDOR_B_TOKEN": TOKEN_B}
                out = subprocess.run([sys.executable, str(SCRIPT), str(config), "--i-have-permission"],
                                     env=env, capture_output=True, text=True, timeout=30)
        finally:
            stack.stop()
        self.assertEqual(out.returncode, 3)
        self.assertIn("| INCONCLUSIVE |", out.stdout)


if __name__ == "__main__":
    unittest.main()
