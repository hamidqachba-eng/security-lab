# 04 — n8n workflow scanner

Static security scanner for exported [n8n](https://n8n.io) workflow JSON. Automations hold API keys and expose
webhooks, so they are worth auditing like code.

```bash
python3 n8nscan.py examples/                       # scan a folder of exports
python3 n8nscan.py workflow.json --format sarif > results.sarif
python3 n8nscan.py exports/ --fail-on medium       # exit 1 in CI if medium or worse
```

Try it on `examples/vulnerable_workflow.json` (intentionally bad) and `examples/clean_workflow.json`.

## Rules

| ID | Severity | Finding |
|----|----------|---------|
| N8N-001 | high | Webhook with no authentication |
| N8N-002 | high | Hard-coded secret (known token formats, or secret-named fields holding literals) |
| N8N-003 | high | Code node using shell, `eval`, `new Function` |
| N8N-004 | high / medium | Execute Command (high when the command contains an expression) |
| N8N-005 | medium / low | TLS verification disabled / plain `http://` |
| N8N-006 | medium | Secret inside pinned test data |
| N8N-007 | info | No error workflow configured |

Secrets are masked in output (first 4 characters + length). SARIF output works with GitHub code scanning.

## AI agent launch gate (`agentscan.py`)

Follows the connections around each AI Agent node and writes a client report (English or Arabic).

```bash
python3 agentscan.py examples/agent_risky.json --html report.html --brand "My Agency"
python3 agentscan.py examples/agent_fixed.json --before examples/agent_risky.json --html recheck.html --lang ar
```

| ID | Severity | Finding |
|----|----------|---------|
| AGT-001 | high | Agent reachable by outsiders can act with no human approval |
| AGT-002 | high (medium with approval) | Agent holds a shell tool |
| AGT-003 | high | The model chooses the web address or writes the SQL |
| AGT-004 | high | All conversations share one memory key |
| AGT-005 | medium | MCP server connected with every tool enabled |
| AGT-006 | low | Agent reachable by outsiders has no system message |
| AGT-007 | medium | Agent starts a sub-workflow this file does not show |
| AGT-008 | medium | Outside input reaches an AI step (not an agent), and a later email node sends what it wrote with no approval |

Exit codes: 0 ready, 1 hold, 2 bad input, 3 conditions or no agent.

Many workflows at once: point it at a backup file (a list, or the `{"data": [...]}` page the n8n API returns) or a folder.
It prints one line per workflow that has an agent, worst first, and with `--html folder/` writes one report each.
Exit 1 if any workflow is on hold.

```bash
python3 agentscan.py n8n-backup.json --html reports/ --lang ar
```

Unknown tools count as able to act, so expect
some false alarms: read each finding before sending a report. It never talks to the agent, so it says nothing
about live behaviour. Node names and defaults were checked against n8n 3.7.5 packages.

## As a GitHub Action

Blocks a pull request when an exported workflow has a high-severity finding. Findings appear as annotations and in the job summary.

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v7
  - uses: hamidqachba-eng/security-lab/04-n8n-workflow-scanner@main   # better: pin a commit SHA
    with:
      path: workflows/      # one export, a backup file or a folder
      fail-on: hold         # or: conditions, never
```

Needs Python 3.11 or newer on the runner (`ubuntu-latest` has it). An unreadable file or a path with no workflow fails the job,
also with `never`. Not listed on the GitHub Marketplace, which requires a repository of its own.

## Example output

Real output on the bundled example, a fictional dental-clinic receptionist (`examples/agent_risky.json`):

```text
[HIGH  ] AGT-001 Cancel appointment: Agent 'Receptionist' reads outside messages and can use this tool with no approval.
[HIGH  ] AGT-001 Find patient: Agent 'Receptionist' reads outside messages and can use this tool with no approval.
[HIGH  ] AGT-003 Find patient: Agent 'Receptionist' writes part of the SQL text itself.
[HIGH  ] AGT-004 Memory: Agent 'Receptionist' uses the same memory key for everyone.
[MEDIUM] AGT-005 Clinic tools: Agent 'Receptionist' gets every tool this MCP server offers, now and later.
[LOW   ] AGT-006 Receptionist: No system message limits what the agent should do.

Agents: 1  Verdict: Hold the launch
```

After the fixes, `agent_fixed.json` checked with `--before agent_risky.json` gives `Verdict: Ready`.

## Tests

```bash
python3 -m pytest -q
```

Test secrets are assembled from fragments at runtime so no token-shaped string is committed.

## Limits

- Pattern matching, not data-flow analysis: it cannot tell if an expression is attacker-controlled.
- Literal-secret detection by field name can false-positive on non-secret fields called `token`.
- Rule IDs and thresholds are my own, not an official n8n standard.
- Not yet run against a large corpus of real-world workflows.

**AGT-008 limits.** It covers email nodes only (Gmail, SMTP, Outlook, SendGrid, Mailgun, Mailjet, Brevo). Chat replies to the sender are left out on purpose.
n8n's "Send and Wait" counts as an approval; an approval built by hand (a wait node, a webhook) is not recognised, so such flows get a medium finding to confirm.
On 361 published templates it fired on 10 workflows. Classifier nodes are ignored because they pick a route rather than write text.
