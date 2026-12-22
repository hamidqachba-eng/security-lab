# security-lab

[![CI](https://github.com/hamidqachba-eng/security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/hamidqachba-eng/security-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Tests](https://img.shields.io/badge/tests-60%20passing-brightgreen)
![Python](https://img.shields.io/badge/python-3.12-blue)

Small, tested security tools and experiments, built to learn by doing and to show the work.
Everything here is **defensive or educational**, runs on your own machines, and ships with tests.

```mermaid
flowchart LR
    subgraph Inputs["Target / log source"]
        A["Live host or VM"]
        B["auth.log"]
        C["n8n workflow JSON"]
        D["Loopback traffic"]
    end
    SG["Scope guard\n(refuses public/non-private targets\nunless --authorized)"]
    A --> SG
    SG --> T01["01 Linux audit\nMarkdown report"]
    B --> T02["02 SSH brute-force detector\nsliding-window, IPv4/IPv6"]
    C --> T04["04 n8n workflow scanner\nsecrets, open webhooks, SARIF"]
    SG --> T03["03 Async port scanner\nasyncio TCP + banner grab"]
    D --> T05["05 Packet lab\nproves HTTP leaks, TLS doesn't"]
    T01 & T02 & T03 & T04 & T05 --> OUT["Test-backed, honest-limits output\n(no secret ever printed in full)"]
```

| # | Project | What it proves | Language | Tests |
|---|---------|----------------|----------|-------|
| 01 | [Linux audit](01-linux-audit/) | Server hardening checks (SSH, accounts, permissions, exposure) as a Markdown report | Bash | fixture-based, shellcheck-clean |
| 02 | [SSH brute-force detector](02-ssh-bruteforce-detector/) | Log parsing, sliding-window detection, IPv4/IPv6, edge cases | Python | pytest |
| 03 | [Async port scanner](03-async-port-scanner/) | TCP, `asyncio`, banner grabbing, a scope guard that refuses non-private targets | Python | pytest |
| 04 | [n8n workflow scanner](04-n8n-workflow-scanner/) | Static analysis of automation workflows: secrets, open webhooks, shell/eval; SARIF output | Python | pytest |
| 05 | [Packet lab](05-packet-lab/) | Captures real packets and proves HTTP leaks a password while TLS does not; writes Wireshark `.pcap` | Python | pytest |

## Run everything

```bash
python3 -m pip install pytest ruff          # dev tools only; the tools themselves use the stdlib
make test                                   # all suites
make lint                                   # ruff + shellcheck
```

Project 05 needs root (raw packet capture on loopback) and `openssl`; its end-to-end test is skipped otherwise.

## Principles

- **Read-only by default.** Nothing blocks, deletes, or changes a host.
- **Scope guards.** The scanner refuses public addresses unless you pass `--authorized`.
- **No secret ever printed in full.** The n8n scanner masks matches; test fixtures build fake keys at runtime so no token-shaped strings are committed.
- **Honest limits.** Each README lists what the tool does *not* do.

## Responsible use

Only test systems you own or have written permission to test. These tools are for learning and defence.

## License

MIT
