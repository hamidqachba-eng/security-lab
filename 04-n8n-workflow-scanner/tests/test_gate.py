import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
EXAMPLES = HERE / "examples"


def gate(tmp_path, path, fail_on="hold"):
    summary, output = tmp_path / "summary.md", tmp_path / "output.txt"
    env = {**os.environ, "GATE_PATH": str(path), "GATE_FAIL_ON": fail_on,
           "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(output)}
    run = subprocess.run([sys.executable, str(HERE / "gate.py")], env=env, capture_output=True, text=True, check=False)
    assert not run.stderr
    read = {p: p.read_text() if p.exists() else "" for p in (summary, output)}
    return run.returncode, run.stdout, read[summary], read[output]


def folder(tmp_path, **files):
    root = tmp_path / "flows"
    root.mkdir()
    for name, content in files.items():
        (root / f"{name}.json").write_text(content if isinstance(content, str) else json.dumps(content))
    return root


def test_risky_agent_blocks_and_fixed_one_passes(tmp_path):
    code, out, summary, output = gate(tmp_path, EXAMPLES / "agent_risky.json")
    assert code == 1 and "::error file=" in out and "AGT-001" in summary and "verdict=hold" in output
    assert gate(tmp_path, EXAMPLES / "agent_fixed.json")[0] == 0


def test_never_reports_without_blocking(tmp_path):
    code, _, summary, _ = gate(tmp_path, EXAMPLES / "agent_risky.json", "never")
    assert code == 0 and "AGT-001" in summary


def test_worst_verdict_in_a_folder_wins_and_other_json_is_ignored(tmp_path):
    root = folder(tmp_path, a=(EXAMPLES / "agent_fixed.json").read_text(), b=(EXAMPLES / "agent_risky.json").read_text(),
                  package={"name": "app"})
    code, out, _, output = gate(tmp_path, root)
    assert code == 1 and "verdict=hold" in output and '"workflows": 2' in out


def test_broken_json_fails_even_in_report_only_mode(tmp_path):
    root = folder(tmp_path, ok=(EXAMPLES / "agent_fixed.json").read_text(), broken="{")
    assert gate(tmp_path, root, "never")[0] == 2


@pytest.mark.parametrize("path", ["missing", "missing.json"])
def test_wrong_path_is_not_a_pass(tmp_path, path):
    assert gate(tmp_path, tmp_path / path)[0] == 2


def test_empty_folder_and_bad_setting_are_not_a_pass(tmp_path):
    assert gate(tmp_path, folder(tmp_path))[0] == 2
    assert gate(tmp_path, EXAMPLES / "agent_fixed.json", "hihg")[0] == 2


def test_hostile_names_cannot_inject_commands_or_html(tmp_path):
    evil = "x\n::set-output name=verdict::ready\n<img src=//evil.example>"
    workflow = json.loads((EXAMPLES / "agent_risky.json").read_text())
    workflow["name"] = evil
    old = "Cancel appointment"  # a node with a high finding, so its name gets printed
    raw = json.dumps(workflow).replace(json.dumps(old), json.dumps(evil))
    _, out, summary, _ = gate(tmp_path, folder(tmp_path, w=raw))
    assert "set-output" in out  # the hostile name really was printed
    assert not any(line.startswith("::set-output") for line in out.splitlines())
    assert "<img" not in summary and "&lt;img" in summary
