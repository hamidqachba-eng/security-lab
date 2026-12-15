"""Tests build fake secrets at runtime from fragments so that no realistic-looking
token is committed to the repo (GitHub push protection would reject it)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import n8nscan


def wf(nodes, **extra):
    return {"name": "T", "nodes": nodes, "settings": {"errorWorkflow": "abc"}, **extra}


def rules(findings):
    return {f.rule for f in findings}


def test_webhook_without_auth_is_high():
    node = {"name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"path": "x"}}
    f = n8nscan.scan_workflow(wf([node]), "t.json")
    assert [(x.rule, x.severity) for x in f] == [("N8N-001", "high")]


def test_webhook_with_header_auth_is_clean():
    node = {"name": "Hook", "type": "n8n-nodes-base.webhook",
            "parameters": {"path": "x", "authentication": "headerAuth"}}
    assert n8nscan.scan_workflow(wf([node]), "t.json") == []


def test_known_token_formats_detected_and_masked():
    stripe = "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0"
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    node = {"name": "Http", "type": "n8n-nodes-base.httpRequest",
            "parameters": {"url": "https://api.example.com",
                           "headerParameters": {"parameters": [
                               {"name": "X-Key", "value": stripe},
                               {"name": "X-Other", "value": aws}]}}}
    f = n8nscan.scan_workflow(wf([node]), "t.json")
    assert len([x for x in f if x.rule == "N8N-002"]) == 2
    blob = json.dumps([x.__dict__ for x in f])
    assert stripe not in blob and aws not in blob  # never leak the full secret


def test_literal_secret_field_flagged_but_expression_and_placeholder_ok():
    bad = {"name": "A", "type": "n8n-nodes-base.httpRequest", "parameters": {"apiKey": "correct-horse-battery"}}
    expr = {"name": "B", "type": "n8n-nodes-base.httpRequest", "parameters": {"apiKey": "={{ $env.API_KEY }}"}}
    ph = {"name": "C", "type": "n8n-nodes-base.httpRequest", "parameters": {"apiKey": "changeme"}}
    f = n8nscan.scan_workflow(wf([bad, expr, ph]), "t.json")
    assert [x.node for x in f if x.rule == "N8N-002"] == ["A"]


def test_authorization_header_pair_detected():
    node = {"name": "H", "type": "n8n-nodes-base.httpRequest", "parameters": {
        "headerParameters": {"parameters": [{"name": "Authorization", "value": "Token abcdefghijkl123"}]}}}
    assert "N8N-002" in rules(n8nscan.scan_workflow(wf([node]), "t.json"))


def test_code_node_dangerous_patterns():
    node = {"name": "Code", "type": "n8n-nodes-base.code",
            "parameters": {"jsCode": "const cp = require('child_process'); return eval(items[0].json.x)"}}
    f = [x for x in n8nscan.scan_workflow(wf([node]), "t.json") if x.rule == "N8N-003"]
    assert len(f) >= 2


def test_safe_code_node_is_clean():
    node = {"name": "Code", "type": "n8n-nodes-base.code", "parameters": {"jsCode": "return items.map(i => i)"}}
    assert n8nscan.scan_workflow(wf([node]), "t.json") == []


def test_execute_command_severity_depends_on_expression():
    static = {"name": "S", "type": "n8n-nodes-base.executeCommand", "parameters": {"command": "ls -la"}}
    dyn = {"name": "D", "type": "n8n-nodes-base.executeCommand", "parameters": {"command": "echo {{ $json.x }}"}}
    sev = {x.node: x.severity for x in n8nscan.scan_workflow(wf([static, dyn]), "t.json")}
    assert sev == {"S": "medium", "D": "high"}


def test_http_and_tls_checks():
    http = {"name": "H", "type": "n8n-nodes-base.httpRequest", "parameters": {"url": "http://example.com/a"}}
    local = {"name": "L", "type": "n8n-nodes-base.httpRequest", "parameters": {"url": "http://localhost:5678/a"}}
    notls = {"name": "T", "type": "n8n-nodes-base.httpRequest",
             "parameters": {"url": "https://x.io", "options": {"allowUnauthorizedCerts": True}}}
    f = n8nscan.scan_workflow(wf([http, local, notls]), "t.json")
    assert sorted(x.node for x in f if x.rule == "N8N-005") == ["H", "T"]


def test_pindata_secret_and_missing_error_workflow():
    pin = {"Node": [{"json": {"token": "abcdefgh12345678"}}]}
    data = {"name": "P", "nodes": [], "pinData": pin}
    assert rules(n8nscan.scan_workflow(data, "t.json")) == {"N8N-006", "N8N-007"}


def test_scan_path_handles_dir_list_exports_and_bad_json(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(wf([{"name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {}}])))
    (tmp_path / "list.json").write_text(json.dumps([wf([]), wf([])]))
    (tmp_path / "broken.json").write_text("{not json")
    findings, errors = n8nscan.scan_path(tmp_path)
    assert len(errors) == 1 and "broken.json" in errors[0]
    assert [f.rule for f in findings] == ["N8N-001"]


def test_exit_codes_and_sarif(tmp_path, capsys):
    p = tmp_path / "w.json"
    p.write_text(json.dumps(wf([{"name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {}}])))
    assert n8nscan.main([str(p), "--format", "sarif"]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"][0]["level"] == "error"
    assert n8nscan.main([str(p), "--fail-on", "high", "--format", "json"]) == 1
    clean = tmp_path / "c.json"
    clean.write_text(json.dumps(wf([])))
    assert n8nscan.main([str(clean)]) == 0
    assert n8nscan.main([str(tmp_path / "nope.json")]) == 2
