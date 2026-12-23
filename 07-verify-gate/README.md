# 07 — verify-gate

A gate that decides whether a build may be called "done". It runs your happy, empty, offline and
break-it checks, fails if the passing test count drops, keeps the raw output as evidence, and can
re-run that evidence later. Python standard library only. Also an agent skill (`SKILL.md`).

```bash
cd examples && python3 ../scripts/verify_gate.py run verify.good.json     # passes
python3 ../scripts/verify_gate.py run verify.broken.json                  # must fail
```

Limits: checks are command-line or HTTP level, not UI clicks. A passing gate shows the checks pass,
not that they are the right checks. See `SKILL.md` for the spec format.
