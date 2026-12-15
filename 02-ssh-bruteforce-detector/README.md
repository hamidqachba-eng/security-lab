# 02 — SSH brute-force detector

Finds source IPs with many failed SSH logins inside a sliding time window.

```bash
python3 detect.py /var/log/auth.log                       # 5 failures in 60s (defaults)
python3 detect.py /var/log/auth.log --threshold 10 --window 120 --allow 203.0.113.0/24
python3 detect.py - --format json < auth.log
```

Exit codes: `0` none found, `1` detections, `2` usage or I/O error.

## How it works

1. Regex-match only `Failed password|publickey|keyboard-interactive` lines (`Invalid user` lines are the
   *same* attempt, so counting them would double the numbers).
2. Parse the timestamp (syslog or ISO). Syslog has no year: use `--year`, with a rollback if the date would be in the future.
3. Per IP, sort events and run a two-pointer sliding window: O(n) per IP.
4. Report offenders, worst first. It never blocks anything.

## Tests

```bash
python3 -m pytest -q
```

Covers bursts vs slow attempts, double counting, unsorted logs, IPv6, allowlists, invalid IPs, impossible dates,
New-Year rollover, and CLI exit codes.

## Limits

- Counts per source IP: it will not catch a distributed attack spread over many IPs.
- Reads a file once; it is not a live monitor (fail2ban does that).
- Only OpenSSH log formats are recognised.
