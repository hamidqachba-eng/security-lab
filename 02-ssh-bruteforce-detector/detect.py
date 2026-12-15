#!/usr/bin/env python3
"""SSH brute-force detector.

Reads an OpenSSH auth log (Debian/Ubuntu auth.log style or rsyslog ISO
timestamps) and reports source IPs with many *failed* logins inside a sliding
time window.

Design notes
- Read-only and idempotent: the same input always gives the same output.
  It never blocks anything; it only reports. Blocking is a human decision.
- Only "Failed password/publickey/keyboard-interactive" lines are counted.
  sshd also logs "Invalid user ..." for the same attempt, so counting both
  would double the numbers.
- Classic syslog timestamps carry no year. We assume the current year (or
  --year) and roll back one year if that would put the event in the future
  (handles a log read just after New Year).

Exit codes: 0 = nothing found, 1 = detections, 2 = usage / I/O error.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path

FAILED_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)
ISO_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
)
SYSLOG_TS_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


@dataclass
class Event:
    ts: float  # epoch seconds
    ip: str
    user: str


@dataclass
class Finding:
    ip: str
    total_failures: int
    max_in_window: int
    first_seen: str
    last_seen: str
    top_users: list[str]


def parse_timestamp(line: str, year: int, now: datetime) -> float | None:
    """Return epoch seconds for a log line, or None if no timestamp is found."""
    m = ISO_TS_RE.match(line)
    if m:
        try:
            return datetime.fromisoformat(m.group("ts")).timestamp()
        except ValueError:
            return None
    m = SYSLOG_TS_RE.match(line)
    if m and m.group("mon") in MONTHS:
        try:
            h, mi, s = (int(x) for x in m.group("time").split(":"))
            dt = datetime(year, MONTHS[m.group("mon")], int(m.group("day")), h, mi, s)
        except ValueError:  # e.g. Feb 30, hour 25
            return None
        if dt > now + timedelta(days=1):  # log from last December, read in January
            dt = dt.replace(year=year - 1)
        return dt.timestamp()
    return None


def parse_events(lines, year: int, now: datetime | None = None):
    """Yield Events; returns (events, skipped_failed_lines)."""
    now = now or datetime.now()
    events: list[Event] = []
    skipped = 0
    for line in lines:
        m = FAILED_RE.search(line)
        if not m:
            continue
        try:
            ipaddress.ip_address(m.group("ip"))  # reject garbage like "1.2.3"
        except ValueError:
            skipped += 1
            continue
        ts = parse_timestamp(line, year, now)
        if ts is None:
            skipped += 1
            continue
        events.append(Event(ts, m.group("ip"), m.group("user")))
    return events, skipped


def is_allowed(ip: str, allow: list[ipaddress._BaseNetwork]) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in allow)


def detect(events: list[Event], threshold: int, window: int,
           allow: list[ipaddress._BaseNetwork] | None = None) -> list[Finding]:
    """Find IPs with >= threshold failures inside any `window`-second span."""
    allow = allow or []
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if not is_allowed(ev.ip, allow):
            by_ip[ev.ip].append(ev)

    findings: list[Finding] = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.ts)  # logs are mostly, not always, ordered
        # Two-pointer sliding window: O(n) per IP.
        left, best = 0, 0
        for right in range(len(evs)):
            while evs[right].ts - evs[left].ts > window:
                left += 1
            best = max(best, right - left + 1)
        if best >= threshold:
            users = Counter(e.user for e in evs)
            findings.append(Finding(
                ip=ip,
                total_failures=len(evs),
                max_in_window=best,
                first_seen=datetime.fromtimestamp(evs[0].ts).isoformat(timespec="seconds"),
                last_seen=datetime.fromtimestamp(evs[-1].ts).isoformat(timespec="seconds"),
                top_users=[u for u, _ in users.most_common(5)],
            ))
    # Worst offenders first; IP as tiebreaker keeps output deterministic.
    return sorted(findings, key=lambda f: (-f.max_in_window, f.ip))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Detect SSH brute-force sources in an auth log.")
    p.add_argument("logfile", help="path to auth log, or - for stdin")
    p.add_argument("--threshold", type=int, default=5, help="failures needed inside the window (default 5)")
    p.add_argument("--window", type=int, default=60, help="window length in seconds (default 60)")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year for syslog-style timestamps (default: current year)")
    p.add_argument("--allow", action="append", default=[], metavar="CIDR",
                   help="ignore this IP/network (repeatable), e.g. your office")
    p.add_argument("--format", choices=["text", "json"], default="text")
    args = p.parse_args(argv)

    if args.threshold < 1 or args.window < 1:
        print("error: --threshold and --window must be >= 1", file=sys.stderr)
        return 2
    try:
        allow = [ipaddress.ip_network(a, strict=False) for a in args.allow]
    except ValueError as exc:
        print(f"error: bad --allow value: {exc}", file=sys.stderr)
        return 2
    try:
        if args.logfile == "-":
            lines = sys.stdin.read().splitlines()
        else:
            # errors="replace": attackers control usernames, which can be invalid UTF-8.
            lines = Path(args.logfile).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        print(f"error: cannot read log: {exc}", file=sys.stderr)
        return 2

    events, skipped = parse_events(lines, args.year)
    findings = detect(events, args.threshold, args.window, allow)

    if args.format == "json":
        print(json.dumps({"skipped_lines": skipped, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        if skipped:
            print(f"note: {skipped} failed-login line(s) skipped (unparseable time or IP)", file=sys.stderr)
        if not findings:
            print("No brute-force sources found.")
        for f in findings:
            print(f"{f.ip:<40} max {f.max_in_window:>4} in {args.window}s | total {f.total_failures:>5} "
                  f"| {f.first_seen} -> {f.last_seen} | users: {', '.join(f.top_users)}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
