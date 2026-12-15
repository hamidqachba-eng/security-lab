#!/usr/bin/env python3
"""Packet lab: prove with captured packets why HTTP leaks passwords and HTTPS does not.

What it does (all on loopback, nothing leaves your machine):
  1. starts a toy login server on plain HTTP and the same one over TLS,
  2. captures loopback traffic with a raw AF_PACKET socket (needs root, Linux),
  3. logs in to both with a known password,
  4. searches the captured bytes for that password and writes Wireshark-readable
     .pcap files you can open to see it yourself.

Expected result: password FOUND in the HTTP capture, NOT FOUND in HTTPS.

No third-party packages. Needs `openssl` on PATH to make a throw-away
self-signed certificate. Wireshark/tshark are optional (only to inspect the pcaps).
"""
from __future__ import annotations

import argparse
import http.server
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

PASSWORD = "S3cretPassw0rd!"  # the marker we hunt for in the captures
ETH_P_ALL = 0x0003
PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1


# ---------------------------------------------------------------- servers
class LoginHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = min(int(self.headers.get("Content-Length", 0)), 4096)  # cap: toy server
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        ok = form.get("password", [""])[0] == PASSWORD
        body = b"welcome" if ok else b"denied"
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep test/CLI output clean
        pass


def make_cert(tmp: Path) -> tuple[Path, Path]:
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
         "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True)
    return cert, key


def start_server(port: int, cert: Path | None = None, key: Path | None = None) -> http.server.HTTPServer:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), LoginHandler)
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ---------------------------------------------------------------- capture
def parse_tcp_frame(frame: bytes):
    """Return (src_port, dst_port, payload) for an Ethernet/IPv4/TCP frame, else None."""
    if len(frame) < 14 + 20 + 20 or frame[12:14] != b"\x08\x00":  # not IPv4
        return None
    ihl = (frame[14] & 0x0F) * 4
    if frame[14 + 9] != 6:  # IP protocol 6 = TCP
        return None
    tcp = 14 + ihl
    if len(frame) < tcp + 20:
        return None
    sport, dport = struct.unpack("!HH", frame[tcp:tcp + 4])
    data_off = (frame[tcp + 12] >> 4) * 4
    return sport, dport, frame[tcp + data_off:]


class Capture:
    """Background raw-socket capture on the loopback interface."""

    def __init__(self, iface: str | None = "lo"):
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        if iface:  # None = leave unbound, i.e. every interface (fallback for odd kernels such as WSL2)
            self.sock.bind((iface, 0))
        self.sock.settimeout(0.2)
        self.frames: list[tuple[float, bytes]] = []
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self._stop.is_set():
            try:
                frame, _addr = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            now = time.time()
            # On loopback a packet can be seen twice (outgoing + received), and some kernels (WSL2)
            # tag them differently, so we do not filter by packet type. Instead drop an exact copy
            # of a frame seen within the last few milliseconds.
            if any(f == frame and now - t < 0.01 for t, f in self.frames[-4:]):
                continue
            self.frames.append((now, frame))

    def __enter__(self):
        self._t.start()
        return self

    def __exit__(self, *exc):
        time.sleep(0.3)  # let the last packets arrive
        self._stop.set()
        self._t.join()
        self.sock.close()

    def frames_for_port(self, port: int):
        out = []
        for ts, f in self.frames:
            parsed = parse_tcp_frame(f)
            if parsed and port in parsed[:2]:
                out.append((ts, f))
        return out


def give_to_invoking_user(path: Path) -> None:
    """Under sudo, hand the file back to the real user so they can delete it later."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid:
        os.chown(path, int(uid), int(gid))


def write_pcap(path: Path, frames: list[tuple[float, bytes]]) -> None:
    """Classic libpcap file; Wireshark/tshark open it directly."""
    with path.open("wb") as fh:
        fh.write(struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for ts, frame in frames:
            sec = int(ts)
            fh.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(frame), len(frame)))
            fh.write(frame)
    give_to_invoking_user(path)


def payload_bytes(frames: list[tuple[float, bytes]], port: int) -> bytes:
    chunks = []
    for _, f in frames:
        parsed = parse_tcp_frame(f)
        if parsed and port in parsed[:2]:
            chunks.append(parsed[2])
    return b"".join(chunks)


def looks_like_tls(data: bytes) -> bool:
    # TLS record header: handshake (0x16) or application data (0x17), version 0x03xx.
    return len(data) >= 3 and data[0] in (0x16, 0x17) and data[1] == 0x03


# ---------------------------------------------------------------- the experiment
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_lab(outdir: Path) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    give_to_invoking_user(outdir)
    http_port, https_port = free_port(), free_port()
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = make_cert(Path(tmp))
        servers = [start_server(http_port), start_server(https_port, cert, key)]
        time.sleep(0.2)
        body = urllib.parse.urlencode({"user": "alice", "password": PASSWORD}).encode()
        def send_requests(iface):
            with Capture(iface) as cap:
                r1 = urllib.request.urlopen(f"http://127.0.0.1:{http_port}/login", body, timeout=5)
                ctx = ssl.create_default_context(cafile=str(cert))  # verify the cert properly
                r2 = urllib.request.urlopen(f"https://localhost:{https_port}/login", body,
                                            timeout=5, context=ctx)
            return cap, (r1.status, r2.status)

        try:
            cap, statuses = send_requests("lo")
            if not cap.frames:  # nothing seen on lo: retry on all interfaces before giving up
                print("note: 0 frames on 'lo', retrying on all interfaces", file=sys.stderr)
                cap, statuses = send_requests(None)
            print(f"capture: {len(cap.frames)} frames total", file=sys.stderr)
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()

    # The form body is URL-encoded ("!" becomes "%21"), so look for both spellings.
    needles = [PASSWORD.encode(), urllib.parse.quote_plus(PASSWORD).encode()]
    result = {"statuses": statuses}
    for name, port in (("http", http_port), ("https", https_port)):
        frames = cap.frames_for_port(port)
        data = payload_bytes(frames, port)
        payloads = [p[2] for _, f in frames if (p := parse_tcp_frame(f)) and p[2]]
        write_pcap(outdir / f"{name}.pcap", frames)
        result[name] = {
            "packets": len(frames),
            "password_visible": any(n in data for n in needles),
            "tls_records": any(looks_like_tls(p) for p in payloads),
        }
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="HTTP vs HTTPS packet capture lab (loopback only).")
    ap.add_argument("--out", type=Path, default=Path("captures"), help="folder for .pcap files")
    args = ap.parse_args(argv)
    try:
        res = run_lab(args.out)
    except PermissionError:
        print("error: raw capture needs root (try: sudo python3 lab.py)", file=sys.stderr)
        return 2
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        print(f"error: openssl is required to build the test certificate: {exc}", file=sys.stderr)
        return 2

    print(f"login responses (HTTP, HTTPS): {res['statuses']}")
    for name in ("http", "https"):
        r = res[name]
        print(f"{name.upper():<6} packets={r['packets']:<3} TLS records={r['tls_records']!s:<5} "
              f"password in capture: {'FOUND (readable by anyone on the path)' if r['password_visible'] else 'not found (encrypted)'}")
    print(f"pcaps written to {args.out}/ (open with Wireshark; filter: tcp.port == <port>)")
    if res["http"]["packets"] == 0 or res["https"]["packets"] == 0:
        print("error: captured 0 packets, so this result proves nothing (is the interface 'lo'?)", file=sys.stderr)
        return 1
    proven = res["http"]["password_visible"] and not res["https"]["password_visible"]
    return 0 if proven else 1


if __name__ == "__main__":
    sys.exit(main())
