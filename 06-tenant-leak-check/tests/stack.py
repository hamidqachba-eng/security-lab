"""Local demo stack: real Postgres + real PostgREST + a tiny stand-in for Supabase Auth."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Newest installed version wins, because the version differs between machines.
_FOUND = sorted(Path("/usr/lib/postgresql").glob("*/bin/initdb"), key=lambda p: int(p.parts[4]))
PG = Path(os.environ.get("PG_BIN") or (_FOUND[-1].parent if _FOUND else "/nonexistent"))
POSTGREST = os.environ.get("POSTGREST") or shutil.which("postgrest")
TABLES = [{"name": "notes", "owner": "user_id"}, {"name": "orders", "owner": "user_id"},
          {"name": "invoices", "owner": "user_id"}, {"name": "drafts", "owner": "user_id"},
          {"name": "products", "public": True}]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def missing():
    """Why the real stack cannot run here, or None."""
    if not (PG / "initdb").exists():
        return "PostgreSQL not found (set PG_BIN)"
    if not POSTGREST:
        return "PostgREST not found (set POSTGREST)"
    if os.geteuid() != 0:
        return "needs root to run Postgres as the postgres user"
    return None


class Stack:
    def __init__(self):
        self.jwt_secret = secrets.token_hex(32)
        self.key = "sb_publishable_demo_" + secrets.token_hex(8)
        # Random per run, so no password is ever stored in a file.
        self.users = {"a@demo.test": (secrets.token_urlsafe(12), "aaaaaaaa-0000-0000-0000-000000000001"),
                      "b@demo.test": (secrets.token_urlsafe(12), "bbbbbbbb-0000-0000-0000-000000000002")}

    def _pg(self, *cmd):
        subprocess.run(["runuser", "-u", "postgres", "--", *map(str, cmd)], check=True,
                       stdout=subprocess.DEVNULL, cwd="/tmp")

    def sql(self, text):
        out = subprocess.run(["psql", "-h", "127.0.0.1", "-p", str(self.pg_port), "-U", "postgres",
                              "-v", "ON_ERROR_STOP=1", "-qAt"], input=text, text=True,
                             check=True, capture_output=True)
        return out.stdout

    def start(self):
        self.dir = Path(tempfile.mkdtemp(prefix="tlc-"))
        shutil.chown(self.dir, "postgres")
        self.pg_port, rest_port = free_port(), free_port()
        self._pg(PG / "initdb", "-D", self.dir / "db", "-U", "postgres", "--auth=trust")
        self._pg(PG / "pg_ctl", "-D", self.dir / "db", "-w", "-l", self.dir / "pg.log", "-o",
                 f"-p {self.pg_port} -k {self.dir} -c listen_addresses=127.0.0.1", "start")
        self.sql((HERE / "schema.sql").read_text())
        env = {**os.environ,
               "PGRST_DB_URI": f"postgres://authenticator@127.0.0.1:{self.pg_port}/postgres",
               "PGRST_DB_SCHEMAS": "public", "PGRST_DB_ANON_ROLE": "anon",
               "PGRST_JWT_SECRET": self.jwt_secret, "PGRST_SERVER_HOST": "127.0.0.1",
               "PGRST_SERVER_PORT": str(rest_port)}
        self.rest = subprocess.Popen([POSTGREST], env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.rest_url = f"http://127.0.0.1:{rest_port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(f"{self.rest_url}/products", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("PostgREST did not start")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.rest.terminate()
        self.rest.wait(10)
        self._pg(PG / "pg_ctl", "-D", self.dir / "db", "-m", "immediate", "stop")
        shutil.rmtree(self.dir, ignore_errors=True)

    def env(self):
        return {"SUPABASE_PUBLISHABLE_KEY": self.key,
                "TLC_A_EMAIL": "a@demo.test", "TLC_A_PASSWORD": self.users["a@demo.test"][0],
                "TLC_B_EMAIL": "b@demo.test", "TLC_B_PASSWORD": self.users["b@demo.test"][0]}

    def token(self, user_id):
        def enc(data):
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
        head = enc(b'{"alg":"HS256","typ":"JWT"}')
        body = enc(json.dumps({"sub": user_id, "role": "authenticated",
                               "exp": int(time.time()) + 600}).encode())
        sig = hmac.new(self.jwt_secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        return f"{head}.{body}.{enc(sig)}"

    def _handler(self):
        stack = self

        class Gateway(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                password, user_id = stack.users.get(data.get("email"), (None, None))
                if not self.path.startswith("/auth/v1/token") or data.get("password") != password:
                    return self.reply(400, b'{"error":"invalid_grant"}')
                self.reply(200, json.dumps({"access_token": stack.token(user_id),
                                            "user": {"id": user_id}}).encode())

            def do_GET(self):
                if self.headers.get("apikey") != stack.key:
                    return self.reply(401, b'{"message":"Invalid API key"}')
                headers = {}
                if self.headers.get("Authorization"):
                    headers["Authorization"] = self.headers["Authorization"]
                request = urllib.request.Request(
                    stack.rest_url + self.path.removeprefix("/rest/v1"), headers=headers)
                try:
                    with urllib.request.urlopen(request, timeout=10) as response:
                        self.reply(response.status, response.read())
                except urllib.error.HTTPError as error:
                    self.reply(error.code, error.read())

        return Gateway
