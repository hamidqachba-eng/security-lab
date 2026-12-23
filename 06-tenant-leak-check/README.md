# 06 — Tenant leak check (Supabase)

Can one user of your app read another user's rows? This signs in as two test users and as a visitor,
then checks what each can read through the real API. Read-only. Python 3 standard library only.

**Only run it on an app you own or have written permission to test.**

## Use

1. Create two test accounts (email and password), each with at least one row per table.
2. Write `leak-check.json`:

```json
{"url": "https://PROJECT.supabase.co",
 "tables": [{"name": "orders", "owner": "user_id"},
            {"name": "products", "public": true}]}
```

3. In your own terminal set `SUPABASE_PUBLISHABLE_KEY`, `TLC_A_EMAIL`, `TLC_A_PASSWORD`, `TLC_B_EMAIL`,
   `TLC_B_PASSWORD`. Never use the secret or service_role key: it bypasses the rules under test.
4. Run `python3 leak_check.py leak-check.json --i-have-permission --out report.md`

Exit codes: `0` pass, `1` leak, `2` setup problem, `3` inconclusive or error.
The folder is also an agent skill (`SKILL.md`).

## Does not cover

Writes, updates, deletes, RPC functions, views, Storage, Edge Functions, Realtime, custom server routes,
column grants. A PASS does not mean the app is secure. Tables meant to be shared in a team show as LEAK.

## Tests

The tests run a real PostgreSQL and PostgREST with a small stand-in for Supabase Auth and planted leaks.
They need root, PostgreSQL 16 and PostgREST (`PG_BIN`, `POSTGREST`); otherwise they are skipped.
`python3 tests/run_demo.py` shows the report before and after the fix.

## Want it run for you?

Fixed-price check with a written report: hamidqachba@gmail.com
