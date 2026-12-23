---
name: tenant-leak-check
description: Check whether one user of a Supabase app can read another user's rows, using two test accounts and read-only requests. Use when asked to test Row Level Security, tenant isolation, or data leaks in a Supabase, Lovable or Bolt app the user owns or has written permission to test.
---

# tenant-leak-check

Signs in as two test users and as a visitor, then checks whose rows each can read through the app's real API. Read-only. Needs Python 3 and nothing else.

## Before you start
1. Ask the user to confirm that they own the app or have written permission (see `references/permission-template.md`). Without it, stop. Never add `--i-have-permission` on your own.
2. Two test accounts (email and password login) must exist, each with at least one row in every table to be tested.
3. Never ask for a password or key in chat. The user sets these variables in their own terminal:
   `SUPABASE_PUBLISHABLE_KEY`, `TLC_A_EMAIL`, `TLC_A_PASSWORD`, `TLC_B_EMAIL`, `TLC_B_PASSWORD`.
   Never use the secret or service_role key: it bypasses the rules being tested.

## Steps
1. Find the tables and their owner column in the migrations or the client code (`.from('...')`). Confirm with the user which tables are public on purpose.
2. Write `leak-check.json`:
   ```json
   {"url": "https://PROJECT.supabase.co",
    "tables": [{"name": "orders", "owner": "user_id"},
               {"name": "products", "public": true}]}
   ```
3. Run: `python3 <skill>/leak_check.py leak-check.json --i-have-permission --out report.md`
4. For each LEAK, read that table's policies and propose a fix as a new migration. The usual fix is `using (user_id = auth.uid())` with RLS enabled. Show it to the user. Do not apply it yourself.
5. After the user applies the fix, rerun and show both reports.

## Results
| Result | Meaning |
|---|---|
| LEAK | Someone can read rows that are not theirs |
| PASS | None of the three identities read others' rows |
| INCONCLUSIVE | A test user has no rows, so an empty answer proves nothing |
| ERROR | Wrong table, wrong column or server error. Not a pass |

Exit codes: 0 pass, 1 leak, 2 setup problem, 3 inconclusive or error.

Tables meant to be shared inside a team will show as LEAK. Confirm the intent before calling it a bug.

## Not covered
Writes, updates and deletes; RPC functions, views, Storage, Edge Functions, Realtime; custom server routes; column-level grants. Say this in every report. Never call the result a penetration test or say the app is "secure".
