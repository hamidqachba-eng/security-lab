# 03 — Async port scanner

TCP connect scan with banner grabbing, written with `asyncio` to understand how scanners work.
For real work use nmap; this exists to learn and to compare against it.

```bash
python3 portscan.py 127.0.0.1 -p 1-1024
python3 portscan.py 192.168.1.10 -p 22,80,443,8000-8100 --format json
```

## Scope guard

Only loopback, private (RFC 1918) and link-local addresses are scanned by default.
A public target is refused (exit 3) unless you pass `--authorized`, which means *you have written permission*.
Hostnames are resolved first and **every** address must pass the check.

## Results

`open` (connected), `closed` (refused), `filtered` (timeout: usually a firewall dropping packets).

## Tests

```bash
python3 -m pytest -q
```

Starts a fake server on loopback and asserts open/closed detection and the banner; checks port parsing,
the scope guard (including mixed private/public DNS answers) and banner sanitisation.

## Limits

- Connect scan only (no SYN scan, no UDP, no service fingerprinting beyond the first banner).
- Concurrency is capped at 500 to stay under typical file-descriptor limits.
- TLS services stay silent without a ClientHello, so they show as open with no banner.
