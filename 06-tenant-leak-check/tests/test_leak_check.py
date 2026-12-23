import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from stack import TABLES, Stack, free_port, missing  # noqa: E402

# CI sets REQUIRE_STACK so a broken setup fails instead of silently skipping.
SKIP = None if os.environ.get("REQUIRE_STACK") else missing()

SCRIPT = ROOT / "leak_check.py"
SNAPSHOT = "".join(f"select md5(string_agg(t::text,'|' order by id)) from {t} t;"
                   for t in ("notes", "orders", "invoices", "drafts", "products"))


@unittest.skipIf(SKIP, SKIP or "")
class LeakCheck(unittest.TestCase):
    def setUp(self):
        self.stack = Stack().start()
        self.addCleanup(self.stack.stop)

    def check(self, tables=TABLES, url=None, env=None, flags=("--i-have-permission",)):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder, "c.json")
            config.write_text(json.dumps({"url": url or self.stack.url, "tables": tables}))
            out = subprocess.run([sys.executable, str(SCRIPT), str(config), *flags],
                                 env={**os.environ, **self.stack.env(), **(env or {})},
                                 capture_output=True, text=True, timeout=60)
        return out.returncode, out.stdout + out.stderr

    def row(self, text, table):
        return next(line for line in text.splitlines() if line.startswith(f"| {table} |"))

    def test_finds_leaks_changes_nothing_and_prints_no_private_data(self):
        before = self.stack.sql(SNAPSHOT)
        code, text = self.check()
        self.assertEqual(code, 1)
        self.assertIn("| PASS |", self.row(text, "notes"))
        self.assertIn("| LEAK |", self.row(text, "orders"))
        self.assertNotIn("visitor", self.row(text, "orders"))
        self.assertIn("visitor with no login", self.row(text, "invoices"))
        self.assertIn("| INCONCLUSIVE |", self.row(text, "drafts"))
        for secret in ("PRIVATE", "demo.test", "aaaaaaaa", self.stack.key,
                       self.stack.env()["TLC_A_PASSWORD"]):
            self.assertNotIn(secret, text)
        self.assertEqual(before, self.stack.sql(SNAPSHOT))

    def test_after_fix_all_pass(self):
        self.stack.sql((ROOT / "tests/fix.sql").read_text())
        code, text = self.check([t for t in TABLES if t["name"] != "drafts"])
        self.assertEqual(code, 0, text)
        self.assertNotIn("| LEAK |", text)

    def test_empty_own_rows_is_never_a_pass(self):
        code, text = self.check([{"name": "drafts", "owner": "user_id"}])
        self.assertEqual(code, 3)
        self.assertNotIn("| PASS |", text)

    def test_leak_is_reported_even_when_one_user_has_no_rows(self):
        self.stack.sql("alter table drafts disable row level security;")
        code, text = self.check([{"name": "drafts", "owner": "user_id"}])
        self.assertEqual(code, 1)

    def test_revoked_visitor_access_is_ok(self):
        self.stack.sql("revoke select on notes from anon;")
        code, text = self.check([{"name": "notes", "owner": "user_id"}])
        self.assertEqual(code, 0, text)

    def test_wrong_table_or_column_is_error_not_pass(self):
        for entry in ({"name": "nope", "owner": "user_id"}, {"name": "notes", "owner": "nope"}):
            code, text = self.check([entry])
            self.assertEqual(code, 3, text)
            self.assertIn("| ERROR |", text)

    def test_refuses_without_permission_flag(self):
        code, text = self.check(flags=())
        self.assertEqual(code, 2)
        self.assertIn("permission", text)

    def test_refuses_secret_keys(self):
        claims = base64.urlsafe_b64encode(b'{"role":"service_role"}').decode().rstrip("=")
        for key in ("sb_secret_x", f"x.{claims}.x"):
            code, text = self.check(env={"SUPABASE_PUBLISHABLE_KEY": key})
            self.assertEqual(code, 2)
            self.assertIn("bypasses RLS", text)

    def test_refuses_bad_setup(self):
        good = [{"name": "notes", "owner": "user_id"}]
        self.assertEqual(self.check([])[0], 2)
        self.assertEqual(self.check([{"name": "products", "public": True}])[0], 2)
        self.assertEqual(self.check([{"name": "notes?x=1", "owner": "user_id"}])[0], 2)
        self.assertEqual(self.check([{"name": "notes"}])[0], 2)
        self.assertEqual(self.check(good, url="http://example.com")[0], 2)
        self.assertEqual(self.check(good, env={"TLC_B_EMAIL": ""})[0], 2)
        self.assertEqual(self.check(good, env={"TLC_B_EMAIL": "A@demo.test"})[0], 2)
        code, text = self.check(good, env={"TLC_A_PASSWORD": "wrong"})
        self.assertEqual(code, 2)
        self.assertIn("login failed for user A", text)
        code, text = self.check(good, env={"TLC_B_PASSWORD": "wrong"})
        self.assertIn("login failed for user B", text)
        self.assertNotIn("wrong", text)

    def test_out_writes_the_report_and_bad_path_is_refused(self):
        notes = [{"name": "notes", "owner": "user_id"}]
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder, "r.md")
            code, text = self.check(notes, flags=("--i-have-permission", "--out", str(out)))
            self.assertEqual(code, 0, text)
            self.assertEqual(out.read_text().strip(), text.strip())
            bad = str(Path(folder, "missing", "r.md"))
            code, text = self.check(notes, flags=("--i-have-permission", "--out", bad))
        self.assertEqual(code, 2)
        self.assertIn("cannot write report", text)

    def test_offline_server(self):
        code, text = self.check(url=f"http://127.0.0.1:{free_port()}")
        self.assertEqual(code, 2)
        self.assertIn("unreachable", text)

    def test_does_not_follow_redirects_with_the_token(self):
        hits = []

        class Redirect(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_POST(self):
                hits.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/stolen")
                self.end_headers()
            do_GET = do_POST

        server = HTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        code, _ = self.check(url=f"http://127.0.0.1:{server.server_port}")
        self.assertEqual(code, 2)
        self.assertNotIn("/stolen", hits)


if __name__ == "__main__":
    unittest.main()
