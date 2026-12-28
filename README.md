# security-lab

[![CI](https://github.com/hamidqachba-eng/security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/hamidqachba-eng/security-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.12-blue)

Security tooling for **AI agents and the apps around them**: the access-control, automation and agent-safety bugs that real products ship with. Small tools, each with tests, a README that lists its limits, and CI.
Everything here is **defensive or educational** and runs on your own machines.

## Start here

| If you want to see | Look at | One line |
|---|---|---|
| AI-agent security | [04 agentscan](04-n8n-workflow-scanner/#ai-agent-launch-gate-agentscanpy) | Reads an exported n8n workflow and reports what a stranger can make the agent do, with a client-ready EN/AR report and a before/after re-check |
| Broken access control (OWASP #1) | [06 tenant leak check](06-tenant-leak-check/) and [08 IDOR scan](08-idor-scan/) | Can one user read another's data? Two test accounts, read-only |
| How I prove work is done | [07 verify-gate](07-verify-gate/) | Break tests, raw evidence, and a separate re-check before anything is called "done" |


```mermaid
flowchart LR
    A["Live host or VM"] --> SG
    B["auth.log"] --> T02
    C["n8n workflow JSON"] --> T04
    D["Loopback traffic"] --> T05
    SG["Scope guard: refuses public targets unless authorized"] --> T01["01 Linux audit: Markdown report"]
    SG --> T03["03 Async port scanner: asyncio TCP plus banner grab"]
    T02["02 SSH brute-force detector: sliding window, IPv4/IPv6"] --> OUT
    T04["04 n8n workflow scanner: secrets, open webhooks, AI-agent launch gate, SARIF"] --> OUT
    T05["05 Packet lab: proves HTTP leaks while TLS does not"] --> OUT
    T01 --> OUT["Test-backed output, no secret ever printed in full"]
    T03 --> OUT
```

| # | Project | What it proves | Language | Tests |
|---|---------|----------------|----------|-------|
| 01 | [Linux audit](01-linux-audit/) | Server hardening checks (SSH, accounts, permissions, exposure) as a Markdown report | Bash | fixture-based, shellcheck-clean |
| 02 | [SSH brute-force detector](02-ssh-bruteforce-detector/) | Log parsing, sliding-window detection, IPv4/IPv6, edge cases | Python | pytest |
| 03 | [Async port scanner](03-async-port-scanner/) | TCP, `asyncio`, banner grabbing, a scope guard that refuses non-private targets | Python | pytest |
| 04 | [n8n workflow scanner](04-n8n-workflow-scanner/) | Static analysis of automation workflows: secrets, open webhooks, shell/eval; SARIF output. `agentscan.py` adds an AI-agent launch gate: what a stranger can make an agent do, with a client-ready report (EN/AR) | Python | pytest |
| 05 | [Packet lab](05-packet-lab/) | Captures real packets and proves HTTP leaks a password while TLS does not; writes Wireshark `.pcap` | Python | pytest |
| 06 | [Tenant leak check](06-tenant-leak-check/) | Can one Supabase user read another's rows? Two test accounts, read-only | Python | real Postgres + PostgREST |
| 07 | [verify-gate](07-verify-gate/) | Proves a build runs before it is called done: break tests, evidence, recheck | Python | pytest |
| 08 | [IDOR scan](08-idor-scan/) | Can one account of any REST API read another account's resource by changing an ID? Two test accounts, read-only | Python | pytest (built-in stand-in server) |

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
