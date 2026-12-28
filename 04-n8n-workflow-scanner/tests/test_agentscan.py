"""Tests for agentscan: each rule must fire on the bad design and stay quiet on the good one."""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import agentscan as a  # noqa: E402

RISKY = json.loads((ROOT / "examples/agent_risky.json").read_text())
FIXED = json.loads((ROOT / "examples/agent_fixed.json").read_text())


def rules(workflow):
    return {(rule, node) for rule, _, node, _ in a.agent_problems(workflow)[0]}


def edit(workflow, node, **changes):
    workflow = copy.deepcopy(workflow)
    target = next(n for n in workflow["nodes"] if n["name"] == node)
    for key, value in changes.items():
        if key in {"type", "disabled"}:
            target[key] = value
        else:
            target["parameters"][key] = value
    return workflow


def test_risky_example_finds_exactly_the_planted_problems():
    assert rules(RISKY) == {
        ("AGT-001", "Cancel appointment"), ("AGT-001", "Find patient"), ("AGT-003", "Find patient"),
        ("AGT-004", "Memory"), ("AGT-005", "Clinic tools"), ("AGT-006", "Receptionist")}


def test_fixed_example_is_ready():
    findings, agents = a.scan(FIXED, "x")
    assert (findings, agents, a.decide(findings, agents)) == ([], 1, "ready")


def test_internal_agent_is_not_reported_as_exposed():
    internal = edit(RISKY, "WhatsApp message", type="n8n-nodes-base.scheduleTrigger")
    assert rules(internal) == {("AGT-003", "Find patient"), ("AGT-005", "Clinic tools")}


def test_chat_trigger_counts_only_when_public():
    chat = edit(RISKY, "WhatsApp message", type=a.LC + "chatTrigger")
    assert ("AGT-004", "Memory") not in rules(chat)
    assert ("AGT-004", "Memory") in rules(edit(chat, "WhatsApp message", public=True))


def test_shell_tool_is_high_and_approval_lowers_it():
    def severity(workflow):
        return [s for r, s, _, _ in a.agent_problems(workflow)[0] if r == "AGT-002"]
    kind = "n8n-nodes-base.executeCommandTool"
    assert severity(edit(RISKY, "Cancel appointment", type=kind)) == ["high"]
    assert severity(edit(FIXED, "Cancel appointment", type=kind)) == ["medium"]


def test_disabled_tool_is_ignored():
    assert ("AGT-001", "Cancel appointment") not in rules(edit(RISKY, "Cancel appointment", disabled=True))


def test_sub_agent_inherits_exposure():
    workflow = copy.deepcopy(RISKY)
    workflow["nodes"] += [{"name": "Helper", "type": a.LC + "agentTool", "parameters": {}},
                          {"name": "Send mail", "type": "n8n-nodes-base.gmailTool", "parameters": {}}]
    workflow["connections"]["Helper"] = {"ai_tool": [[{"node": "Receptionist"}]]}
    workflow["connections"]["Send mail"] = {"ai_tool": [[{"node": "Helper"}]]}
    assert ("AGT-001", "Send mail") in rules(workflow)


@pytest.mark.parametrize("url,expected", [
    ("={{ $fromAI('url') }}", True), ("https://{host}/x", True), ("=https://{{ $fromAI('h') }}/x", True),
    ("https://api.example.com/{id}", False), ("=https://api.example.com/{{ $fromAI('id') }}", False),
    ("={{ $json.base }}/x", False), ("", False)])
def test_only_a_model_chosen_host_is_flagged(url, expected):
    assert bool(a.MODEL_PICKS_HOST.match(url)) is expected


@pytest.mark.parametrize("kind,parameters,expected", [
    ("vectorStoreQdrant", {"mode": "retrieve-as-tool"}, False), ("baserowTool", {}, False),
    ("baserowTool", {"operation": "delete"}, True), ("gmailTool", {}, True),
    ("httpRequestTool", {}, False), ("httpRequestTool", {"method": "POST"}, True), ("someNewTool", {}, True)])
def test_can_act(kind, parameters, expected):
    assert a.can_act({"type": "x." + kind, "parameters": parameters}) is expected


def test_sub_workflow_is_a_question_not_an_accusation():
    found = rules(edit(RISKY, "Cancel appointment", type=a.LC + "toolWorkflow"))
    assert ("AGT-007", "Cancel appointment") in found and ("AGT-001", "Cancel appointment") not in found


def test_no_agent_is_never_ready():
    assert a.decide([], 0) == "no_agent"


def test_report_escapes_workflow_text():
    page = a.render(a.scan(RISKY, "x")[0], 1, "<script>alert(1)</script>", "en", "<b>x", None)
    assert "<script>" not in page and "<b>x" not in page


def test_every_rule_has_advice_in_both_languages():
    source = (ROOT / "agentscan.py").read_text() + (ROOT / "n8nscan.py").read_text()
    used = {f"{p}-00{i}" for p in ("AGT", "N8N") for i in range(1, 9) if f'"{p}-00{i}", ' in source}
    assert used <= a.ADVICE.keys()
    assert all(set(v) == {"en", "ar"} for v in a.ADVICE.values())
    assert a.TEXT["en"].keys() == a.TEXT["ar"].keys()


def test_cli_exit_codes_and_recheck(tmp_path, capsys):
    risky, fixed = str(ROOT / "examples/agent_risky.json"), str(ROOT / "examples/agent_fixed.json")
    assert a.main([risky]) == 1
    out = tmp_path / "r.html"
    assert a.main([fixed, "--before", risky, "--html", str(out), "--lang", "ar"]) == 0
    assert "dir=rtl" in out.read_text() and "أُصلح: 7" in out.read_text()
    assert a.main([str(ROOT / "examples/clean_workflow.json")]) == 3


@pytest.mark.parametrize("content", ["", "{}", "[]", "nope", '{"nodes": 5}', '{"nodes": [], "connections": {"a": 5}}'])
def test_bad_input_is_an_error(tmp_path, content):
    file = tmp_path / "bad.json"
    file.write_text(content)
    assert a.main([str(file)]) == 2


def test_missing_file_is_an_error():
    assert a.main(["/nope.json"]) == 2


def write_backup(tmp_path, wrapper=False):
    """A backup holding the two examples, a workflow with no agent, and one broken workflow."""
    items = [RISKY, FIXED, json.loads((ROOT / "examples/clean_workflow.json").read_text()),
             {"name": "broken", "nodes": [], "connections": {"a": 5}}]
    file = tmp_path / "backup.json"
    file.write_text(json.dumps({"data": items} if wrapper else items))
    return file


@pytest.mark.parametrize("wrapper", [False, True])
def test_backup_with_many_workflows(tmp_path, capsys, wrapper):
    out = tmp_path / "reports"
    assert a.main([str(write_backup(tmp_path, wrapper)), "--html", str(out), "--lang", "ar"]) == 1
    text = capsys.readouterr().out
    assert "HOLD       agents=1 high=4  Demo clinic receptionist (fictional)" in text
    assert text.index("HOLD") < text.index("ERROR") < text.index("READY")
    assert "4 workflows: 1 hold, 1 error, 0 conditions, 1 ready, 1 no_agent" in text
    assert len(list(out.glob("*.html"))) == 2  # only workflows that have an agent get a report


def test_folder_skips_unreadable_files_loudly(tmp_path, capsys):
    (tmp_path / "ok.json").write_text(json.dumps(FIXED))
    (tmp_path / "bad.json").write_text("not json")
    (tmp_path / "other.json").write_text("{}")
    assert a.main([str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert "skipped" in captured.err and "bad.json" in captured.err


def test_folder_with_nothing_to_read_is_an_error(tmp_path):
    (tmp_path / "x.json").write_text("{}")
    assert a.main([str(tmp_path)]) == 2


# ---- AGT-008: outside input -> AI step -> a message goes out

def flow(trigger="n8n-nodes-base.formTrigger", model=a.LC + "anthropic", send="n8n-nodes-base.gmail", **send_parameters):
    """trigger -> model step -> send step, the shape of an auto-reply built without an agent."""
    nodes = [{"name": "Form", "type": trigger, "parameters": {}},
             {"name": "Write reply", "type": model, "parameters": {}},
             {"name": "Send", "type": send, "parameters": send_parameters}]
    connections = {"Form": {"main": [[{"node": "Write reply"}]]}, "Write reply": {"main": [[{"node": "Send"}]]}}
    return {"name": "flow", "nodes": nodes, "connections": connections}


def test_model_text_from_outside_that_gets_sent_is_a_question_of_approval():
    findings, agents = a.scan(flow(), "x")
    assert agents == 0 and ("AGT-008", "Send") in {(f.rule, f.node) for f in findings}
    assert a.decide(findings, agents) == "conditions"  # it has no agent, but it is not "nothing to judge"


@pytest.mark.parametrize("changes", [
    {"trigger": "n8n-nodes-base.scheduleTrigger"},        # nobody outside can write to it
    {"send": "n8n-nodes-base.gmail", "operation": "sendAndWait"},  # a person approves
    {"send": "n8n-nodes-base.gmail", "operation": "getAll"},       # it reads, it does not send
    {"send": "n8n-nodes-base.set"},                        # not a message
    {"model": "n8n-nodes-base.code"}])                     # not an AI step
def test_agt_008_stays_quiet_when_the_risk_is_not_there(changes):
    send_parameters = {k: v for k, v in changes.items() if k == "operation"}
    other = {k: v for k, v in changes.items() if k != "operation"}
    assert "AGT-008" not in {r for r, _ in rules(flow(**other, **send_parameters))}


def test_plain_http_call_to_a_model_api_counts():
    workflow = flow(model="n8n-nodes-base.httpRequest")
    assert "AGT-008" not in {r for r, _ in rules(workflow)}
    workflow["nodes"][1]["parameters"] = {"url": "https://api.anthropic.com/v1/messages"}
    assert ("AGT-008", "Send") in rules(workflow)


def test_disabled_model_step_or_unconnected_branch_is_ignored():
    workflow = flow()
    workflow["nodes"][1]["disabled"] = True
    assert "AGT-008" not in {r for r, _ in rules(workflow)}
    split = flow()
    split["connections"]["Write reply"] = {"main": [[]]}  # the model step no longer feeds the send step
    assert "AGT-008" not in {r for r, _ in rules(split)}


def test_no_ai_step_and_no_finding_is_still_nothing_to_judge():
    assert a.decide([], 0) == "no_agent"


def test_batch_lists_and_reports_a_workflow_that_has_no_agent_but_does_have_agt_008(tmp_path, capsys):
    file = tmp_path / "backup.json"
    file.write_text(json.dumps([flow(), json.loads((ROOT / "examples/clean_workflow.json").read_text())]))
    out = tmp_path / "reports"
    assert a.main([str(file), "--html", str(out)]) == 0
    assert "CONDITIONS" in capsys.readouterr().out and len(list(out.glob("*.html"))) == 1


@pytest.mark.parametrize("changes,expected", [
    ({}, True),                                                              # an empty Gmail node sends (n8n default)
    ({"resource": "label", "operation": "getAll"}, False),
    ({"resource": "label", "operation": "addLabels"}, False),
    ({"resource": "draft", "operation": "create"}, False),                  # a draft is not sent
    ({"resource": "message", "operation": "reply"}, True),
    ({"operation": "markAsRead"}, False)])
def test_gmail_only_counts_when_it_sends(changes, expected):
    assert (("AGT-008", "Send") in rules(flow(**changes))) is expected


def test_a_classifier_that_only_picks_a_route_is_not_a_text_writer():
    assert "AGT-008" not in {r for r, _ in rules(flow(model=a.LC + "textClassifier"))}
