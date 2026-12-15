# 05 — Packet lab: why HTTP leaks passwords and HTTPS does not

Starts a tiny login server over plain HTTP and over TLS (loopback only), captures the traffic with a raw
`AF_PACKET` socket, logs in with a known password, and searches the captured bytes for it.

```bash
sudo python3 lab.py --out captures
```

Example output:

```
login responses (HTTP, HTTPS): (200, 200)
HTTP   packets=13  TLS records=False password in capture: FOUND (readable by anyone on the path)
HTTPS  packets=16  TLS records=True  password in capture: not found (encrypted)
```

It writes `captures/http.pcap` and `captures/https.pcap`. Open them in Wireshark and follow the TCP stream:
the HTTP one shows `password=S3cretPassw0rd%21` in clear text; the HTTPS one shows a TLS handshake and
unreadable application data.

## Why `%21`?

HTML forms URL-encode the body, so `!` is sent as `%21`. My first version searched only for the raw password and
reported "not found" on the HTTP capture; the search now checks both spellings. Worth remembering when hunting
secrets in captures.

## Tests

```bash
sudo python3 -m pytest -q          # the end-to-end test is skipped without root
```

## Limits

- Loopback only, IPv4 only, Linux only (`AF_PACKET`).
- WSL2 (found while recording a demo): the first version filtered by packet type and captured **0 packets** there, so it reported "not found" for both. It now dedupes by content and refuses to report a result when nothing was captured.
- The test certificate is self-signed and thrown away; the client verifies it against that cert.
- TLS 1.3 hides even the certificate; this lab shows that the *password* is protected, not the full TLS threat model.
