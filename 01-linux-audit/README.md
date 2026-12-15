# 01 — Linux security audit

`audit.sh` inspects a Linux host and prints a Markdown report with PASS / WARN / FAIL rows.
It only reads; it changes nothing.

```bash
sudo ./audit.sh > report.md          # root gives full coverage (shadow file, firewall)
AUDIT_ROOT=/path/to/tree ./audit.sh  # audit a copy of a filesystem tree (how the tests work)
```

Exit code is `1` if any check FAILs, so it works in CI or cron.

## Checks

| Area | Checks |
|------|--------|
| SSH | `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`, including `sshd_config.d` drop-ins (first match wins) |
| Accounts | extra UID 0 users, accounts with empty passwords, sudo/wheel members |
| Permissions | `/etc/passwd`, `/etc/shadow`, `sshd_config`, world-writable files under `/etc` |
| Network | listening ports (via `ss`, falls back to `/proc/net/tcp`), firewall present |
| Updates | automatic security updates installed |

## Tests

```bash
bash tests/run_tests.sh   # builds an insecure and a hardened fake tree and asserts the report
shellcheck audit.sh
```

## What it does not do

- It reads config files, not the running daemon: use `sshd -T` for the effective runtime config.
- No CIS benchmark mapping, no package CVE scanning, no container/Kubernetes checks.
- Firewall and port checks are skipped in `AUDIT_ROOT` mode.
- Debian/Ubuntu-first; RHEL-family coverage is partial (updates check only).
