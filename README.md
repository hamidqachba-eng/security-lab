# security-lab

[![CI](https://github.com/hamidqachba-eng/security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/hamidqachba-eng/security-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Tests](https://img.shields.io/badge/tests-175-brightgreen)
![Python](https://img.shields.io/badge/python-3.12-blue)

Security tools for AI agents and the apps around them, plus the fundamentals underneath.
Each project is small, tested, and says what it does not cover.

**Short on time?** Start with the [agent attack lab](09-agent-attack-lab/). It assumes the model is already hijacked
and tests what the code still stops: 8 of 8 attacks work on the undefended agent, 0 of 8 on the defended one.

```bash
git clone https://github.com/hamidqachba-eng/security-lab && cd security-lab
python3 09-agent-attack-lab/attack_lab.py    # no install, no API key, no network
```

## AI agent security

| Project | Question it answers |
|---|---|
| [09 Agent attack lab](09-agent-attack-lab/) | If an attacker controls the model, what can the agent still do? Eight attacks mapped to OWASP, seven defences, each proven by removing it |
| [04 n8n agent and workflow scanner](04-n8n-workflow-scanner/) | What can a stranger make this n8n agent do? Reads the export only; reports in SARIF, or client-ready HTML in English and Arabic |

## Access control and release checks

| Project | Question it answers |
|---|---|
| [06 Tenant leak check](06-tenant-leak-check/) | Can one Supabase user read another's rows? Tested against real Postgres and PostgREST |
| [08 IDOR scan](08-idor-scan/) | Can one account read another's data by changing an ID? Works on any REST API, read-only |
| [07 verify-gate](07-verify-gate/) | Does the build really run, or does it only claim to? Break tests, saved evidence, independent recheck |

## Fundamentals

| Project | Question it answers |
|---|---|
| [01 Linux audit](01-linux-audit/) | Is this server hardened? SSH, accounts, permissions, exposure (Bash) |
| [02 SSH brute-force detector](02-ssh-bruteforce-detector/) | Who is hammering SSH? Sliding window over `auth.log`, IPv4 and IPv6 |
| [03 Async port scanner](03-async-port-scanner/) | What is listening? `asyncio`, banner grabbing, refuses public targets by default |
| [05 Packet lab](05-packet-lab/) | Does HTTP really leak passwords? Captures the packets and compares with TLS |

Also on Apify: [Website Security Snapshot](https://apify.com/hamidqachba/website-security-snapshot), a headers, TLS and cookie audit.

## Run everything

```bash
python3 -m pip install pytest ruff          # dev tools only; the tools themselves use the stdlib
make test                                   # all suites
make lint                                   # ruff + shellcheck
```

Project 05 needs root (raw packet capture on loopback) and `openssl`; its end-to-end test is skipped otherwise.

## Principles

- **Read-only by default.** Nothing blocks, deletes, or changes a host.
- **Scope guards.** The port scanner refuses public addresses unless you pass `--authorized`; the tenant leak check refuses to run without `--i-have-permission`.
- **No secret ever printed in full.** The n8n scanner masks matches; test fixtures build fake keys at runtime so no token-shaped strings are committed.
- **Honest limits.** Each README lists what the tool does *not* do.

## Responsible use

Only test systems you own or have written permission to test. These tools are for learning and defence.

## License

MIT
