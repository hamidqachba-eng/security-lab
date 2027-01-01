#!/usr/bin/env python3
"""GitHub Action entry point for agentscan: annotations on the pull request, a job summary, and an exit code.

Reads GATE_PATH and GATE_FAIL_ON. Exit codes: 0 pass, 1 blocked, 2 nothing could be checked or a file was unreadable.
Workflow and node names come from the pull request, so they are escaped everywhere they are printed.
"""
from __future__ import annotations

import html
import json
import os
import sys
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036 -  agentscan needs datetime.UTC; say so instead of failing with an ImportError
    print("::error::n8n agent launch gate needs Python 3.11 or newer. Add actions/setup-python before it.")
    sys.exit(2)

from agentscan import decide, load_workflows, scan  # noqa: E402

RANK = ["no_agent", "ready", "conditions", "hold"]
BLOCKS = {"hold": {"hold"}, "conditions": {"hold", "conditions"}, "never": set()}
LEVEL = {"high": "error", "medium": "warning"}
MAX_SUMMARY = 900_000  # GitHub rejects a step summary above 1 MiB


def command(text: str, is_property: bool = False) -> str:
    """Escape for a workflow command, so a node name cannot start a command of its own."""
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if is_property else text


def cell(text: str) -> str:
    """Escape for an HTML table cell. Markdown is not parsed inside one, so links and images stay plain text."""
    return html.escape(" ".join(text.split()))


def candidates(root: Path) -> list[Path]:
    if not root.is_dir():
        return [root]
    files = (p for p in root.rglob("*.json") if not {".git", "node_modules"} & set(p.relative_to(root).parts))
    return sorted(p for p in files if p.is_file())


def main() -> int:
    root = Path(os.environ.get("GATE_PATH") or ".")
    fail_on = os.environ.get("GATE_FAIL_ON") or "hold"
    if fail_on not in BLOCKS:
        print(f"::error::fail-on must be one of: {', '.join(BLOCKS)}")
        return 2

    rows, unreadable = [], 0
    for file in candidates(root):
        try:
            workflows = load_workflows(file)
        except (OSError, ValueError) as exc:
            # In a folder, a JSON file that is simply not a workflow (package.json) is normal. A broken one is not.
            if root.is_dir() and str(exc) == "no n8n workflow found":
                continue
            unreadable += 1
            print(f"::error file={command(str(file), True)}::{command(f'cannot check this file: {exc}')}")
            continue
        for _, workflow in workflows:
            try:
                findings, agents = scan(workflow, str(file))
            except (AttributeError, TypeError, ValueError, KeyError) as exc:
                unreadable += 1
                print(f"::error file={command(str(file), True)}::{command(f'cannot check a workflow: {type(exc).__name__}')}")
                continue
            rows.append((decide(findings, agents), str(file), str(workflow.get("name") or "(unnamed)"), findings))
            for f in findings:
                if f.severity in LEVEL:
                    print(f"::{LEVEL[f.severity]} file={command(f.file, True)},title={command(f.rule, True)}::"
                          f"{command(f'{f.node}: {f.message}')}")

    if not rows and not unreadable:  # a wrong path must not look like a pass
        print(f"::error::{command(f'no n8n workflow found in {root}')}")
        return 2

    rows.sort(key=lambda r: (-RANK.index(r[0]), r[1], r[2]))
    verdict = rows[0][0] if rows else ""
    write_summary(rows, unreadable)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"verdict={verdict}\n")
    print(json.dumps({"verdict": verdict, "workflows": len(rows), "unreadable": unreadable}))
    if unreadable:
        return 2
    return 1 if any(r[0] in BLOCKS[fail_on] for r in rows) else 0


def write_summary(rows: list, unreadable: int) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    parts = ["## n8n agent launch gate\n\n"]
    if unreadable:
        parts.append(f"**{unreadable} file(s) or workflow(s) could not be checked.** See the log.\n\n")
    parts.append("<table><tr><th>Verdict</th><th>Workflow</th><th>Severity</th><th>Rule</th><th>Finding</th></tr>\n")
    size = sum(map(len, parts))
    for verdict, file, name, findings in rows:
        shown = [f for f in findings if f.severity in LEVEL]
        for f in shown or [None]:
            detail = (f.severity, f.rule, f"{f.node}: {f.message}") if f else ("", "", "No high or medium findings")
            columns = (verdict, f"{name} ({file})", *detail)
            line = "<tr>" + "".join(f"<td>{cell(c)}</td>" for c in columns) + "</tr>\n"
            size += len(line.encode())
            if size > MAX_SUMMARY:
                parts.append("</table>\n\nThe list was cut here. The log has every finding.\n")
                break
            parts.append(line)
        else:
            continue
        break
    else:
        parts.append("</table>\n")
    parts.append("\nStatic check of the export only. It does not talk to the agent.\n")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("".join(parts))


if __name__ == "__main__":
    sys.exit(main())
