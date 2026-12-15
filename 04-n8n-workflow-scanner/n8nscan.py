#!/usr/bin/env python3
"""n8n workflow security scanner.

Static analysis of exported n8n workflow JSON files. Finds the mistakes that
leak secrets or expose automations:

  N8N-001  Webhook with no authentication
  N8N-002  Hard-coded secret (known token formats, or secret-like field names)
  N8N-003  Code node using shell / eval / dynamic function construction
  N8N-004  Execute Command node (HIGH if the command contains an expression)
  N8N-005  HTTP Request over plain http:// or with TLS verification disabled
  N8N-006  Secret stored in pinned (test) data
  N8N-007  No error workflow configured (informational)

Output: text, JSON, or SARIF 2.1.0 (usable by GitHub code scanning).
Secrets are NEVER printed in full: findings show a masked preview only.

Limits (be honest in reviews): this is pattern matching, not data-flow
analysis. It cannot tell whether an expression is attacker-controlled, and it
does not read n8n's credential store (credentials are referenced by id only).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SEVERITIES = ["info", "low", "medium", "high"]  # ascending

# Token formats with distinctive prefixes. Regexes are anchored on the prefix
# so ordinary words do not trigger them.
TOKEN_PATTERNS: dict[str, re.Pattern[str]] = {
    "AWS access key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Stripe secret key": re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "OpenAI-style key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "Bearer token": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    "Private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
# Field names that usually hold secrets. Only flagged when the value is a
# literal (not an n8n expression starting with "=") of reasonable length.
SECRET_KEY_RE = re.compile(r"(api[_-]?key|secret|passw(?:or)?d|token|authorization)", re.IGNORECASE)
PLACEHOLDER_RE = re.compile(r"^(?:x+|\*+|changeme|your[_-].*|<.*>|todo|null|none)$", re.IGNORECASE)

DANGEROUS_CODE = [
    (re.compile(r"child_process|\bexecSync\b|\bspawnSync\b|\bexec\s*\("), "runs shell commands"),
    (re.compile(r"\beval\s*\("), "uses eval()"),
    (re.compile(r"new\s+Function\s*\("), "builds code with new Function()"),
    (re.compile(r"\bos\.system\b|\bsubprocess\b"), "runs shell commands (Python)"),
]
CODE_NODE_TYPES = {"n8n-nodes-base.code", "n8n-nodes-base.function", "n8n-nodes-base.functionItem"}


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    workflow: str
    node: str
    path: str
    message: str


def mask(value: str) -> str:
    """Show just enough to locate a secret, never enough to use it."""
    return value[:4] + "…" + f"({len(value)} chars)" if len(value) > 8 else "…"


def walk(obj: Any, path: str = "") -> Iterator[tuple[str, str, Any]]:
    """Yield (path, key, value) for every leaf in a nested dict/list."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk(v, f"{path}.{k}" if path else str(k))
        return
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, f"{path}[{i}]")
        return
    key = re.split(r"[.\[]", path)[-1] if path else ""
    # for list items, use the nearest dict key name (e.g. "value" of a header)
    yield path, key, obj


def _secret_findings(params: Any, base: str) -> Iterator[tuple[str, str]]:
    """Yield (path, description) for secrets inside a parameters/pinData blob."""
    # Header/query "name: value" pairs hide the secret under a generic 'value'.
    named_values: dict[str, str] = {}
    for path, _key, val in walk(params, base):
        if isinstance(val, str):
            named_values[path] = val
    for path, val in named_values.items():
        for label, pat in TOKEN_PATTERNS.items():
            if pat.search(val):
                yield path, f"{label} found ({mask(pat.search(val).group(0))})"
                break
        else:
            key = re.split(r"[.\[]", path)[-1]
            literal = not val.startswith("=")
            if literal and SECRET_KEY_RE.search(key) and len(val) >= 8 and not PLACEHOLDER_RE.match(val):
                yield path, f"secret-like field '{key}' holds a literal value ({mask(val)})"
    # sibling name/value pairs: {"name": "Authorization", "value": "..."}
    yield from _name_value_pairs(params, base)


def _name_value_pairs(obj: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(obj, dict):
        name, value = obj.get("name"), obj.get("value")
        if (isinstance(name, str) and isinstance(value, str) and SECRET_KEY_RE.search(name)
                and not value.startswith("=") and len(value) >= 8 and not PLACEHOLDER_RE.match(value)):
            yield f"{path}.value", f"header/parameter '{name}' holds a literal value ({mask(value)})"
        for k, v in obj.items():
            yield from _name_value_pairs(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _name_value_pairs(v, f"{path}[{i}]")


def scan_workflow(data: dict, file: str) -> list[Finding]:
    wf_name = str(data.get("name", "(unnamed)"))
    out: list[Finding] = []

    def add(rule, sev, node, path, msg):
        out.append(Finding(rule, sev, file, wf_name, node, path, msg))

    for idx, node in enumerate(data.get("nodes", []) or []):
        if not isinstance(node, dict):
            continue
        ntype, nname = str(node.get("type", "")), str(node.get("name", f"node{idx}"))
        params = node.get("parameters", {}) or {}
        base = f"nodes[{idx}].parameters"

        if ntype == "n8n-nodes-base.webhook" and params.get("authentication", "none") == "none":
            add("N8N-001", "high", nname, f"{base}.authentication",
                "Webhook is reachable without authentication; anyone who learns the URL can trigger it.")

        for path, desc in _secret_findings(params, base):
            add("N8N-002", "high", nname, path, f"Hard-coded secret: {desc}. Move it to an n8n credential.")

        if ntype in CODE_NODE_TYPES:
            code = str(params.get("jsCode") or params.get("functionCode") or params.get("pythonCode") or "")
            for pat, why in DANGEROUS_CODE:
                if pat.search(code):
                    add("N8N-003", "high", nname, f"{base}.jsCode", f"Code node {why}.")

        if ntype == "n8n-nodes-base.executeCommand":
            cmd = str(params.get("command", ""))
            injectable = "{{" in cmd
            add("N8N-004", "high" if injectable else "medium", nname, f"{base}.command",
                "Execute Command with expression in the command string: shell-injection risk if any part "
                "is user-controlled." if injectable else "Execute Command node runs shell commands on the host.")

        if ntype == "n8n-nodes-base.httpRequest":
            url = str(params.get("url", ""))
            if re.match(r"=?\s*http://(?!localhost|127\.0\.0\.1)", url):
                add("N8N-005", "low", nname, f"{base}.url", "Plain HTTP: data and credentials are readable on the network.")
            opts = params.get("options", {}) or {}
            if opts.get("allowUnauthorizedCerts") is True:
                add("N8N-005", "medium", nname, f"{base}.options.allowUnauthorizedCerts",
                    "TLS certificate verification is disabled.")

    for path, desc in _secret_findings(data.get("pinData", {}) or {}, "pinData"):
        add("N8N-006", "medium", "(pinData)", path, f"Pinned test data contains a secret: {desc}. Unpin before sharing.")

    settings = data.get("settings", {}) or {}
    if not settings.get("errorWorkflow"):
        add("N8N-007", "info", "(workflow)", "settings.errorWorkflow",
            "No error workflow set; failures may go unnoticed.")
    return out


def scan_path(target: Path) -> tuple[list[Finding], list[str]]:
    files = sorted(target.rglob("*.json")) if target.is_dir() else [target]
    findings: list[Finding] = []
    errors: list[str] = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{f}: {exc}")
            continue
        # Exports may be a single workflow or a list of workflows.
        for wf in data if isinstance(data, list) else [data]:
            if isinstance(wf, dict) and "nodes" in wf:
                findings += scan_workflow(wf, str(f))
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    findings.sort(key=lambda x: (order[x.severity], x.file, x.rule, x.path))
    return findings, errors


def to_sarif(findings: list[Finding]) -> dict:
    level = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = sorted({f.rule for f in findings})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "n8nscan", "rules": [{"id": r} for r in rules]}},
            "results": [{
                "ruleId": f.rule,
                "level": level[f.severity],
                "message": {"text": f"[{f.workflow} / {f.node}] {f.message}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}}}],
            } for f in findings],
        }],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Scan n8n workflow JSON exports for security issues.")
    ap.add_argument("path", type=Path, help="workflow .json file or directory of exports")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="high",
                    help="exit 1 if any finding is at least this severe (default high)")
    args = ap.parse_args(argv)

    if not args.path.exists():
        print(f"error: {args.path} not found", file=sys.stderr)
        return 2
    findings, errors = scan_path(args.path)
    for e in errors:
        print(f"warning: skipped unreadable file {e}", file=sys.stderr)

    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=False))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2, ensure_ascii=False))
    else:
        for f in findings:
            print(f"[{f.severity.upper():<6}] {f.rule} {f.workflow} / {f.node}\n         {f.message}\n         at {f.file}: {f.path}")
        counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}
        print("\nSummary: " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
