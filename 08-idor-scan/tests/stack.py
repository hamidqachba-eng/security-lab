"""A tiny, dependency-free stand-in REST API used by the tests.

Two modes, chosen per request by the Authorization header's token:
- VULNERABLE: /resource/{id} returns the resource for ANY valid token (classic IDOR).
- FIXED:      /resource/{id} returns 403 unless the token owns that id.

No real framework, no database: good enough to prove idor_scan.py's own logic
without needing a real target app installed.
"""
import contextlib
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN_A, TOKEN_B = "token-a-secret", "token-b-secret"
ID_A, ID_B = "11", "22"
RESOURCES = {ID_A: {"owner": "A", "balance": 500}, ID_B: {"owner": "B", "balance": 900}}
OWNER_OF_TOKEN = {TOKEN_A: "A", TOKEN_B: "B"}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_handler(vulnerable):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass  # keep test output quiet

        def do_GET(self):
            if not self.path.startswith("/resource/"):
                return self._send(404, {"error": "not found"})
            resource_id = self.path.removeprefix("/resource/")
            auth = self.headers.get("Authorization", "")
            token = auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else None
            resource = RESOURCES.get(resource_id)
            if resource is None:
                return self._send(404, {"error": "not found"})
            if token not in OWNER_OF_TOKEN:
                return self._send(401, {"error": "unauthorized"})
            if vulnerable or OWNER_OF_TOKEN[token] == resource["owner"]:
                return self._send(200, resource)
            return self._send(403, {"error": "forbidden"})

        def _send(self, status, body):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
    return Handler


class Stack:
    """Starts the stand-in API on 127.0.0.1 and stops it on .stop()."""

    def __init__(self, vulnerable=True):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self._server = HTTPServer(("127.0.0.1", self.port), make_handler(vulnerable))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        with contextlib.suppress(Exception):
            self._server.shutdown()
            self._server.server_close()
