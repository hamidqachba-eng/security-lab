#!/usr/bin/env python3
"""verify_gate - one shared "definition of done" gate for every build.

Usage:
    python3 verify_gate.py run     verify.json [--raw] [--claims report.md]
    python3 verify_gate.py recheck .verify/evidence/<run>/manifest.json

What it enforces (see README.md):
  * every check is really executed; raw stdout/stderr is saved + hashed
  * the four customer categories (happy / empty / offline / break) must each
    have a check, or be skipped with a written reason that is reported
  * every "touched" surface must be covered by at least one check
  * test-count ratchet: the number of passing tests may never go down
  * "should work"-style claims in a report file fail the gate
  * `recheck` re-runs everything from a fresh process (the separate verifier)

Stdlib only. Exit codes: 0 = gate passed, 1 = gate failed, 2 = bad spec/usage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

REQUIRED_KINDS = ("happy", "empty", "offline", "break")
# Phrases that mean "I did not actually run it".
BANNED_CLAIMS = re.compile(
    r"\bshould (now |also )?work\b|\bprobably (works|fine)\b|\bi believe it works\b"
    r"|\bin theory\b|\bwill work\b",
    re.IGNORECASE,
)
# A crash is never an acceptable answer to bad input, unless a check opts in.
DEFAULT_FORBIDDEN = ["Traceback (most recent call last)"]
OUTPUT_CAP = 200_000  # bytes kept per stream; protects the evidence dir


class SpecError(Exception):
    """The spec file itself is wrong (exit code 2)."""


# --------------------------------------------------------------------------- #
# Data
# --------------------------------------------------------------------------- #
@dataclass
class Result:
    id: str
    kind: str
    covers: list[str]
    status: str  # "pass" | "fail"
    reasons: list[str] = field(default_factory=list)
    exit_code: int | None = None
    duration_s: float = 0.0
    evidence: str = ""
    sha256: str = ""
    isolation: str = ""  # how "offline" was enforced, if relevant


# --------------------------------------------------------------------------- #
# Spec loading / validation
# --------------------------------------------------------------------------- #
def load_spec(path: Path) -> dict:
    try:
        spec = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SpecError(f"spec not found: {path}") from None
    except json.JSONDecodeError as exc:
        raise SpecError(f"spec is not valid JSON: {exc}") from None
    if not isinstance(spec, dict):
        raise SpecError("spec must be a JSON object")
    checks = spec.get("checks")
    if not isinstance(checks, list) or not checks:
        raise SpecError("spec needs a non-empty 'checks' list")
    seen: set[str] = set()
    for c in checks:
        for key in ("id", "kind", "cmd"):
            if key not in c:
                raise SpecError(f"check missing '{key}': {c}")
        if c["id"] in seen:
            raise SpecError(f"duplicate check id: {c['id']}")
        seen.add(c["id"])
        if c["kind"] not in REQUIRED_KINDS + ("extra",):
            raise SpecError(
                f"check {c['id']}: kind must be one of {REQUIRED_KINDS + ('extra',)}"
            )
        if not isinstance(c["cmd"], list) or not all(isinstance(x, str) for x in c["cmd"]):
            raise SpecError(f"check {c['id']}: cmd must be a list of strings (no shell)")
    skips = spec.get("skip", {})
    for kind, reason in skips.items():
        if kind not in REQUIRED_KINDS:
            raise SpecError(f"skip: unknown category '{kind}'")
        if not isinstance(reason, str) or len(reason.strip()) < 10:
            raise SpecError(f"skip.{kind}: give a real reason (>= 10 chars)")
    return spec


# --------------------------------------------------------------------------- #
# Running one check
# --------------------------------------------------------------------------- #
def _offline_wrapper() -> tuple[list[str], str]:
    """Return (command prefix, description). Prefer a real network namespace."""
    if shutil.which("unshare"):
        probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True)
        if probe.returncode == 0:
            return ["unshare", "-rn"], "network namespace (no interfaces)"
    return [], "env-proxy only (WEAK: code that ignores proxies can still reach the net)"


def _short(text: str, limit: int = 80) -> str:
    """Readable stdin for the evidence header (full input stays in the spec)."""
    return repr(text) if len(text) <= limit else repr(text[:limit]) + f"... (+{len(text) - limit} chars)"


def _clip(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="replace")
    return data[:OUTPUT_CAP]


def _run_once(check: dict, cwd: Path) -> tuple[int | None, str, str, str, str]:
    """Execute the command once. Returns (code, stdout, stderr, isolation, error)."""
    cmd = list(check["cmd"])
    env = {**os.environ, **{k: str(v) for k, v in check.get("env", {}).items()}}
    isolation = ""
    if check["kind"] == "offline":
        prefix, isolation = _offline_wrapper()
        cmd = prefix + cmd
        if not prefix:  # best-effort fallback so it still means something
            for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
                env[var] = "http://127.0.0.1:9"
            env["NO_PROXY"] = ""
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            input=check.get("stdin", "").encode(),
            capture_output=True,
            timeout=check.get("timeout", 30),
        )
    except subprocess.TimeoutExpired as exc:
        return None, _clip(exc.stdout), _clip(exc.stderr), isolation, f"timeout after {check.get('timeout', 30)}s"
    except FileNotFoundError as exc:
        return None, "", "", isolation, f"command not found: {exc.filename}"
    return proc.returncode, _clip(proc.stdout), _clip(proc.stderr), isolation, ""


def run_check(check: dict, cwd: Path, outdir: Path) -> Result:
    start = time.monotonic()
    reasons: list[str] = []
    repeat = int(check.get("repeat", 1))
    runs = [_run_once(check, cwd) for _ in range(max(1, repeat))]
    code, out, err, isolation, error = runs[0]
    combined = out + err

    if error:
        reasons.append(error)
    expect = check.get("expect_exit", 0)
    if code is not None and code != expect:
        reasons.append(f"exit code {code}, expected {expect}")
    for needle in check.get("must_include", []):
        if needle not in combined:
            reasons.append(f"missing expected text: {needle!r}")
    forbidden = list(check.get("must_not_include", []))
    if not check.get("allow_traceback", False):
        forbidden += DEFAULT_FORBIDDEN
    for needle in forbidden:
        if needle in combined:
            reasons.append(f"forbidden text present: {needle!r}")
    if repeat > 1 and check.get("stable", False):
        sigs = {(r[0], r[1]) for r in runs}  # same exit + same stdout every time
        if len(sigs) != 1:
            reasons.append(f"not idempotent: {len(sigs)} distinct outcomes in {repeat} runs")

    duration = time.monotonic() - start
    evidence = outdir / f"{check['id']}.txt"
    body = (
        f"# check: {check['id']}  kind: {check['kind']}\n"
        f"# cmd: {check['cmd']}\n# stdin: {_short(check.get('stdin', ''))}\n"
        f"# isolation: {isolation or 'none'}\n# exit: {code}  duration: {duration:.2f}s\n"
        f"--- stdout ---\n{out}\n--- stderr ---\n{err}\n"
    )
    evidence.write_text(body, encoding="utf-8")
    return Result(
        id=check["id"],
        kind=check["kind"],
        covers=check.get("covers", []),
        status="fail" if reasons else "pass",
        reasons=reasons,
        exit_code=code,
        duration_s=round(duration, 3),
        evidence=evidence.name,
        sha256=hashlib.sha256(body.encode()).hexdigest(),
        isolation=isolation,
    )


# --------------------------------------------------------------------------- #
# Gate-level rules
# --------------------------------------------------------------------------- #
def ratchet_check(spec: dict, cwd: Path, outdir: Path) -> tuple[Result | None, int | None]:
    """Test-count ratchet: passing-test count may never decrease."""
    cfg = spec.get("ratchet")
    if not cfg:
        return None, None
    baseline_path = (cwd / cfg["baseline_file"]).resolve()
    check = {
        "id": "ratchet-tests",
        "kind": "extra",
        "cmd": cfg["tests_cmd"],
        "timeout": cfg.get("timeout", 120),
        "covers": ["tests"],
    }
    res = run_check(check, cwd, outdir)
    text = (outdir / res.evidence).read_text(encoding="utf-8")
    match = re.search(cfg["count_regex"], text)
    if not match:
        res.status, res.reasons = "fail", res.reasons + [f"count_regex {cfg['count_regex']!r} matched nothing"]
        return res, None
    count = int(match.group(1))
    if count < 1:
        res.status = "fail"
        res.reasons.append("0 tests ran: a gate with no tests proves nothing")
    baseline = 0
    if baseline_path.exists():
        baseline = json.loads(baseline_path.read_text())["count"]
    if count < baseline:
        res.status = "fail"
        res.reasons.append(f"test count dropped: {count} < baseline {baseline} (tests deleted or skipped?)")
    elif res.status == "pass" and count > baseline:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps({"count": count}))
    return res, count


def gate_findings(spec: dict, results: list[Result]) -> tuple[list[str], dict[str, str]]:
    """Structural failures + declared skips (independent of individual checks)."""
    problems: list[str] = []
    skips: dict[str, str] = spec.get("skip", {})
    present = {c["kind"] for c in spec["checks"]}
    for kind in REQUIRED_KINDS:
        if kind not in present and kind not in skips:
            problems.append(f"no '{kind}' check and no declared skip")
        if kind in present and kind in skips:
            problems.append(f"'{kind}' is both checked and skipped; remove the skip")
    covered = {c for r in results for c in r.covers}
    for item in spec.get("touched", []):
        if item not in covered:
            problems.append(f"touched but never exercised: {item}")
    return problems, skips


def scan_claims(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return [f"claims file not found: {path}"]
    return [
        f"line {i}: banned claim {m.group(0)!r}"
        for i, line in enumerate(text.splitlines(), 1)
        for m in BANNED_CLAIMS.finditer(line)
    ]


# --------------------------------------------------------------------------- #
# Orchestration + report
# --------------------------------------------------------------------------- #
def git_sha(cwd: Path) -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=cwd, capture_output=True, timeout=5)
        return out.stdout.decode().strip() if out.returncode == 0 else "no-git"
    except Exception:
        return "no-git"


def execute(spec_path: Path, claims: Path | None) -> tuple[dict, Path]:
    spec = load_spec(spec_path)
    cwd = (spec_path.parent / spec.get("cwd", ".")).resolve()
    # Microseconds + exist_ok=False in a retry loop: two runs can never share a dir.
    base = cwd / ".verify" / "evidence"
    base.mkdir(parents=True, exist_ok=True)
    for attempt in range(100):
        run_id = f"{datetime.now():%Y%m%d-%H%M%S-%f}-{os.getpid()}-{attempt}"
        outdir = base / run_id
        try:
            outdir.mkdir()
            break
        except FileExistsError:
            continue
    else:
        raise SpecError("could not allocate a unique evidence directory")

    results = [run_check(c, cwd, outdir) for c in spec["checks"]]
    ratchet_res, count = ratchet_check(spec, cwd, outdir)
    if ratchet_res:
        results.append(ratchet_res)
    problems, skips = gate_findings(spec, results)
    claim_hits = scan_claims(claims) if claims else []

    passed = (
        all(r.status == "pass" for r in results) and not problems and not claim_hits
    )
    manifest = {
        "spec": str(spec_path.resolve()),
        "spec_sha256": hashlib.sha256(spec_path.read_bytes()).hexdigest(),
        "run_id": run_id,
        "git": git_sha(cwd),
        "test_count": count,
        "gate_passed": passed,
        "gate_problems": problems,
        "claim_hits": claim_hits,
        "skips": skips,
        "proposal_only": spec.get("proposal_only", []),
        "results": [asdict(r) for r in results],
    }
    manifest_path = outdir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest, manifest_path


def print_report(manifest: dict, manifest_path: Path, raw: bool) -> None:
    outdir = manifest_path.parent
    res = manifest["results"]
    print(f"\n=== VERIFY GATE  git={manifest['git']}  run={manifest['run_id']} ===")
    for r in res:
        mark = "PASS" if r["status"] == "pass" else "FAIL"
        iso = f"  [{r['isolation']}]" if r["isolation"] else ""
        print(f"[{mark}] {r['kind']:<7} {r['id']}  (exit={r['exit_code']}, {r['duration_s']}s){iso}")
        for why in r["reasons"]:
            print(f"        -> {why}")
        if raw or r["status"] == "fail":  # failures always show their raw output
            body = (outdir / r["evidence"]).read_text(encoding="utf-8").splitlines()
            for line in body[:25]:
                print(f"        | {line}")
            if len(body) > 25:
                print(f"        | ... ({len(body) - 25} more lines in {r['evidence']})")
    for p in manifest["gate_problems"]:
        print(f"[GATE ] {p}")
    for h in manifest["claim_hits"]:
        print(f"[CLAIM] {h}")

    tested = [r["id"] for r in res if r["status"] == "pass"]
    failed = [r["id"] for r in res if r["status"] == "fail"]
    untested = [p for p in manifest["gate_problems"] if p.startswith("touched")]
    not_done = (
        [f"failed: {i}" for i in failed]
        + [f"skipped {k}: {v}" for k, v in manifest["skips"].items()]
        + [p for p in manifest["gate_problems"] if not p.startswith("touched")]
    )
    print("\n--- STATUS ---")
    print(f"Implemented and tested : {', '.join(tested) or '-'}")
    print(f"Implemented but untested: {'; '.join(untested) or '-'}")
    print(f"Proposal only          : {'; '.join(manifest['proposal_only']) or '-'}")
    print(f"Not done / skipped     : {'; '.join(not_done) or '-'}")
    print(f"\nEvidence: {manifest_path}")
    print("GATE: " + ("PASSED" if manifest["gate_passed"] else "FAILED"))


def recheck(manifest_path: Path) -> int:
    """Separate verifier: tamper check on old evidence, then a fresh re-run."""
    old = json.loads(manifest_path.read_text(encoding="utf-8"))
    spec_path = Path(old["spec"])
    bad = []
    if hashlib.sha256(spec_path.read_bytes()).hexdigest() != old["spec_sha256"]:
        bad.append("spec changed since the original run")
    for r in old["results"]:
        body = (manifest_path.parent / r["evidence"]).read_text(encoding="utf-8")
        if hashlib.sha256(body.encode()).hexdigest() != r["sha256"]:
            bad.append(f"evidence tampered: {r['evidence']}")
    new, new_path = execute(spec_path, None)
    old_status = {r["id"]: r["status"] for r in old["results"]}
    for r in new["results"]:
        if old_status.get(r["id"]) != r["status"]:
            bad.append(f"result differs on re-run: {r['id']} was {old_status.get(r['id'])}, now {r['status']}")
    print_report(new, new_path, raw=False)
    for b in bad:
        print(f"[RECHECK] {b}")
    ok = not bad and new["gate_passed"]
    print("RECHECK: " + ("CONFIRMED" if ok else "NOT CONFIRMED"))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Shared definition-of-done gate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    run_p = sub.add_parser("run")
    run_p.add_argument("spec", type=Path)
    run_p.add_argument("--raw", action="store_true", help="print raw output of every check")
    run_p.add_argument("--claims", type=Path, help="report file to scan for 'should work' claims")
    rc_p = sub.add_parser("recheck")
    rc_p.add_argument("manifest", type=Path)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "run":
            manifest, path = execute(args.spec, args.claims)
            print_report(manifest, path, args.raw)
            return 0 if manifest["gate_passed"] else 1
        return recheck(args.manifest)
    except SpecError as exc:
        print(f"SPEC ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
