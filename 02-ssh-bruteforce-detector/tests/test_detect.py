import ipaddress
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import detect

NOW = datetime(2026, 12, 15, 12, 0, 0)
SCRIPT = Path(__file__).resolve().parent.parent / "detect.py"


def fail_line(sec, ip="203.0.113.9", user="root", ts_fmt="syslog"):
    if ts_fmt == "iso":
        return (f"2026-12-15T01:12:{sec:02d}.000000+00:00 host sshd[1]: "
                f"Failed password for {user} from {ip} port 22 ssh2")
    return f"Dec 15 01:12:{sec:02d} host sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


def test_burst_is_detected_and_slow_attempts_are_not():
    burst = [fail_line(s) for s in range(10)]  # 10 in 10s
    slow = [f"Dec 15 0{h}:00:00 host sshd[1]: Failed password for bob from 198.51.100.7 port 22 ssh2"
            for h in range(1, 8)]  # 7 spread over hours
    events, skipped = detect.parse_events(burst + slow, 2026, NOW)
    found = detect.detect(events, threshold=5, window=60)
    assert [f.ip for f in found] == ["203.0.113.9"]
    assert found[0].max_in_window == 10 and skipped == 0


def test_invalid_user_variant_counts_once_not_twice():
    lines = [
        "Dec 15 01:00:00 h sshd[1]: Invalid user admin from 192.0.2.1 port 1",
        "Dec 15 01:00:00 h sshd[1]: Failed password for invalid user admin from 192.0.2.1 port 1 ssh2",
    ]
    events, _ = detect.parse_events(lines, 2026, NOW)
    assert len(events) == 1


def test_iso_timestamps_and_unsorted_input():
    lines = [fail_line(s, ts_fmt="iso") for s in (9, 1, 5, 3, 7, 2)]  # shuffled
    events, _ = detect.parse_events(lines, 2026, NOW)
    found = detect.detect(events, threshold=6, window=10)
    assert len(found) == 1 and found[0].total_failures == 6


def test_allowlist_cidr_skips_trusted_networks():
    lines = [fail_line(s, ip="10.0.0.5") for s in range(10)]
    events, _ = detect.parse_events(lines, 2026, NOW)
    allow = [ipaddress.ip_network("10.0.0.0/24")]
    assert detect.detect(events, 5, 60, allow) == []


def test_ipv6_source_works():
    lines = [fail_line(s, ip="2001:db8::1") for s in range(6)]
    events, _ = detect.parse_events(lines, 2026, NOW)
    assert detect.detect(events, 5, 60)[0].ip == "2001:db8::1"


def test_garbage_ip_and_bad_dates_are_skipped_not_crashing():
    lines = [
        "Dec 15 01:00:00 h sshd[1]: Failed password for x from 1.2.3 port 1 ssh2",
        "Feb 30 01:00:00 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2",
        "no timestamp sshd Failed password for x from 192.0.2.1 port 1 ssh2",
    ]
    events, skipped = detect.parse_events(lines, 2026, NOW)
    assert events == [] and skipped == 3


def test_december_log_read_in_january_rolls_back_a_year():
    jan = datetime(2027, 1, 2, 9, 0, 0)
    ts = detect.parse_timestamp("Dec 31 23:59:00 h sshd", 2027, jan)
    assert datetime.fromtimestamp(ts).year == 2026


def test_cli_exit_codes_and_json(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("\n".join(fail_line(s) for s in range(8)) + "\n", encoding="utf-8")
    def run(*a):
        return subprocess.run([sys.executable, str(SCRIPT), *a, "--year", "2026"],
                              capture_output=True, text=True, check=False)

    r = run(str(log), "--format", "json")
    assert r.returncode == 1
    assert json.loads(r.stdout)["findings"][0]["ip"] == "203.0.113.9"
    assert run(str(log), "--threshold", "50").returncode == 0
    assert run(str(tmp_path / "missing.log")).returncode == 2
    assert run(str(log), "--allow", "not-a-cidr").returncode == 2
