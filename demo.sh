#!/usr/bin/env bash
# Paced demo of all five projects, made for screen-recording a short reel.
#   ./demo.sh            normal pace (~60-70 s)
#   DEMO_SPEED=0 ./demo.sh   no pauses (for testing)
# Safe: only touches loopback and temp files. Project 05 needs sudo for packet capture.
set -u
cd "$(dirname "$0")" || exit 1
P="${DEMO_SPEED:-1.5}"
TMP="$(mktemp -d)"
trap 'kill "$LISTENER" 2>/dev/null; rm -rf "$TMP"' EXIT
LISTENER=""

title() { printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; sleep "$P"; }
run()   { printf '\033[1;32m$ %s\033[0m\n' "$*"; sleep "$P"; "$@"; sleep "$P"; }

title "01 Linux audit: server hardening report"
run bash -c "./01-linux-audit/audit.sh | head -n 18"

title "02 SSH brute-force detector"
python3 - "$TMP/auth.log" <<'EOF'
import sys
lines = [f"Dec 15 10:00:{s:02d} kali sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2" for s in range(12)]
lines += ["Dec 15 09:00:00 kali sshd[1]: Failed password for bob from 198.51.100.7 port 22 ssh2"]
open(sys.argv[1], "w").write("\n".join(lines) + "\n")
EOF
run python3 02-ssh-bruteforce-detector/detect.py "$TMP/auth.log" --threshold 5 --window 60

title "03 Async port scanner (refuses public targets)"
python3 -c "
import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1',2222)); s.listen()
while True:
    c,_=s.accept(); c.sendall(b'SSH-2.0-DemoServer\r\n'); c.close()
" &
LISTENER=$!
sleep 1
run python3 03-async-port-scanner/portscan.py 127.0.0.1 -p 2220-2225
run python3 03-async-port-scanner/portscan.py 8.8.8.8 -p 53

title "04 n8n workflow scanner"
run bash -c "python3 04-n8n-workflow-scanner/n8nscan.py 04-n8n-workflow-scanner/examples/vulnerable_workflow.json | head -n 16"

title "05 Packet lab: HTTP leaks, HTTPS does not"
if [ "$(id -u)" -eq 0 ]; then
  run python3 05-packet-lab/lab.py --out "$TMP/caps"
else
  run sudo python3 05-packet-lab/lab.py --out "$TMP/caps"
fi

title "Tests"
if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi
run bash -c "$SUDO python3 -m pytest -q -p no:cacheprovider 02-ssh-bruteforce-detector 03-async-port-scanner 04-n8n-workflow-scanner 05-packet-lab 2>&1 | tail -n 2"
printf '\n\033[1mgithub: security-lab\033[0m\n'
