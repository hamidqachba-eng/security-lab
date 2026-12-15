#!/usr/bin/env python3
"""Async TCP connect scanner with banner grabbing and a scope guard.

Educational tool: compare its output with `nmap -sT -sV` on a machine you own.

Safety
- By default only loopback / private / link-local addresses are allowed.
  Scanning anything else requires --authorized, which is a statement that you
  have written permission from the owner. Unauthorized scanning can be illegal.
- Hostnames are resolved first and *every* resolved address must pass the guard
  (a name that resolves to both a private and a public IP is refused).

Failure points handled: connect timeouts, "too many open files" (concurrency is
capped), resets, and non-text banners (sanitised before printing).
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import socket
import sys
from dataclasses import asdict, dataclass

HTTP_PORTS = {80, 8000, 8080, 8888}
MAX_CONCURRENCY = 500  # stays well under typical `ulimit -n` of 1024


@dataclass
class PortResult:
    host: str
    port: int
    state: str  # open | closed | filtered
    banner: str = ""


def parse_ports(spec: str) -> list[int]:
    """'22,80,8000-8010' -> sorted unique ports. Raises ValueError on bad input."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                raise ValueError(f"bad range: {part}")
            rng = range(lo, hi + 1)
        else:
            rng = range(int(part), int(part) + 1)
        for p in rng:
            if not 1 <= p <= 65535:
                raise ValueError(f"port out of range: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def resolve(target: str) -> list[str]:
    """Return all IP addresses for a literal IP or hostname."""
    try:
        return [str(ipaddress.ip_address(target))]
    except ValueError:
        pass
    infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    return sorted({i[4][0] for i in infos})


def is_in_default_scope(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return addr.is_loopback or addr.is_private or addr.is_link_local


def check_scope(addresses: list[str], authorized: bool) -> None:
    """Raise PermissionError if any address is out of scope."""
    if authorized:
        return
    outside = [a for a in addresses if not is_in_default_scope(a)]
    if outside:
        raise PermissionError(
            f"refusing to scan non-private address(es): {', '.join(outside)}. "
            "Only scan systems you own or have written permission to test; "
            "pass --authorized to confirm that."
        )


def clean_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    # Drop control characters (a hostile server could try terminal escape tricks).
    return "".join(c if c.isprintable() else " " for c in text).strip()[:120]


async def probe(host: str, port: int, timeout: float, sem: asyncio.Semaphore) -> PortResult:
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        except ConnectionRefusedError:
            return PortResult(host, port, "closed")
        except (asyncio.TimeoutError, OSError):
            # Timeout or unreachable: a firewall dropping packets looks like this.
            return PortResult(host, port, "filtered")

        banner = b""
        try:
            if port in HTTP_PORTS:  # web servers speak only when spoken to
                writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
                await writer.drain()
            banner = await asyncio.wait_for(reader.read(256), timeout=min(timeout, 1.0))
        except (asyncio.TimeoutError, OSError):
            pass  # open port that stays silent (e.g. TLS waiting for ClientHello)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        return PortResult(host, port, "open", clean_banner(banner))


async def scan(host: str, ports: list[int], timeout: float, concurrency: int) -> list[PortResult]:
    sem = asyncio.Semaphore(min(concurrency, MAX_CONCURRENCY))
    results = await asyncio.gather(*(probe(host, p, timeout, sem) for p in ports))
    return sorted(results, key=lambda r: r.port)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Async TCP connect scan (own systems only).")
    ap.add_argument("target", help="IP or hostname")
    ap.add_argument("-p", "--ports", default="1-1024", help="e.g. 22,80,8000-8100 (default 1-1024)")
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--concurrency", type=int, default=200)
    ap.add_argument("--authorized", action="store_true",
                    help="I have written permission to scan a non-private target")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
        addresses = resolve(args.target)
        check_scope(addresses, args.authorized)
    except PermissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    host = addresses[0]
    results = asyncio.run(scan(host, ports, args.timeout, args.concurrency))
    shown = [r for r in results if r.state == "open"]
    if args.format == "json":
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        print(f"Scan of {args.target} ({host}): {len(shown)} open of {len(ports)} ports")
        for r in shown:
            print(f"  {r.port:>5}/tcp open  {r.banner}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
