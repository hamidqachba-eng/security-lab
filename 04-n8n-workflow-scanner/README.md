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
