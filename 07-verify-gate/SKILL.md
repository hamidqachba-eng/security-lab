---
name: verify-gate
description: "Use before declaring ANY build, fix or automation done (agents, n8n flows, APIs, sites, scripts). Runs Hamid's definition-of-done as a shared gate: real runs, empty/offline/break tests, raw evidence, test-count ratchet, independent recheck."
---

# verify-gate

Shared agent-platform-core component. Every build calls this one gate instead of re-inventing "done". It extends `agent-eval-harness`: that skill tests what an agent *says*; this gate proves the *whole build* runs, and can call the eval harness as one of its checks.

## When to use
Before writing "done", "fixed" or "ready" on anything. Especially for code that touches money, messaging (WhatsApp/Twilio/SMS) or client data.

## Steps
1. **List what you touched** (buttons, endpoints, nodes, flags, commands) as `touched` ids.
2. **Write `verify.json`** next to the project (stdlib only, no shell strings):
   - `checks[]`: `{id, kind, cmd[], stdin?, expect_exit?, must_include?, must_not_include?, timeout?, repeat?+stable?, env?, covers[]}`
   - `kind` is one of `happy | empty | offline | break | extra`. Each of the first four is REQUIRED, or declared in `skip: {kind: "reason >=10 chars"}`; skips are reported, never hidden.
   - `touched[]`: every id must be `covers`-ed by a check, else the gate fails.
   - `ratchet`: `{tests_cmd[], count_regex, baseline_file}` - passing-test count may never drop (blocks deleted tests); 0 tests fails.
   - `proposal_only[]`: things not built yet, listed honestly.
   - To gate an agent: add an `extra` check whose `cmd` runs the agent-eval-harness pytest suite.
3. **Run:** `python3 scripts/verify_gate.py run verify.json --raw [--claims report.md]`
   - Offline checks run in a network namespace (`unshare -rn`) when available; otherwise the report says the isolation is WEAK.
   - Any "should work / probably works" in the claims file fails the gate.
4. **Fix the code, never the test.** A failing check is never deleted, loosened or skipped silently.
5. **Separate verifier (do not grade your own homework):** in a fresh session or sub-agent run `python3 scripts/verify_gate.py recheck .verify/evidence/<run>/manifest.json`. It detects an edited spec or tampered evidence and re-executes every check. For high-stakes work (money, client messaging) this step is mandatory.
6. **Report** with the raw gate output pasted, then the status split: Implemented and tested / Implemented but untested / Proposal only / Not done, plus what you could not verify.

## Exit codes
0 gate passed, 1 gate failed, 2 bad spec.

## Limits (state them in the report)
- Checks are CLI/HTTP-level. Browser or phone UI clicks are not covered: add a script (curl/Playwright) as a check or list the UI as "not verified".
- `recheck` proves repeatability and untampered evidence, not that the checks are the right ones. A human or a second agent must still review the spec.
- Without `unshare` support the offline test is weak (proxy env only).

## Self-test
`python3 -m pytest scripts/tests -v` (18 tests). Demo: `cd examples && python3 ../scripts/verify_gate.py run verify.good.json` passes; `verify.broken.json` must fail on 3 checks.
