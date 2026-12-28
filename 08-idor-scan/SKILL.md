---
name: idor-scan
description: Check whether one logged-in account of a REST API can read another account's resource by changing an ID in the URL (IDOR / Broken Access Control). Use when asked to test authorization, access control, or horizontal privilege escalation on any REST API the user owns or has written permission to test.
---

# idor-scan

Reads a resource as account A, as account B, and as a visitor with no token at all, then checks whose resource each can read through the app's real API. Read-only. Needs Python 3 and nothing else. Generic over any REST API with a numeric or string ID in its path (`/resource/{id}`), unlike `tenant-leak-check`, which is Supabase/PostgREST-specific.

## Before you start
1. Ask the user to confirm that they own the app or have written permission (see `references/permission-template.md`). Without it, stop. Never add `--i-have-permission` on your own.
2. Two test accounts must already exist and be logged in, each with at least one resource it owns (e.g. account A's own basket/order/profile id).
3. Never ask for a password in chat. The user captures each account's own token/cookie value themselves from their browser's DevTools (Network or Application tab) and sets it in their own terminal: `IDOR_A_TOKEN`, `IDOR_B_TOKEN`. A token is a bearer credential too — never type it in chat, never log it.

## Steps
1. Find one endpoint that reads a single resource by ID (e.g. `GET /api/orders/{id}`, `GET /rest/basket/{id}`). Confirm with the user which auth scheme it uses (`Authorization: Bearer ...` or a cookie).
2. Write `idor-scan.json`:
   ```json
   {"url": "https://api.example.com",
    "auth_header": "Authorization",
    "auth_format": "Bearer {token}",
    "resources": [{"name": "order", "path": "/api/orders/{id}", "a_id": "101", "b_id": "202"}],
    "check_anonymous": true}
   ```
3. Run: `python3 <skill>/idor_scan.py idor-scan.json --i-have-permission --out report.md`
4. For each LEAK, find the server-side handler for that route and check whether it filters by the resource's owner, not just by "is signed in". Propose a fix that scopes the query to the authenticated user's own ID (e.g. `WHERE id = ? AND user_id = ?`, never `WHERE id = ?` alone). Show it to the user. Do not apply it yourself.
5. After the user applies the fix, rerun and show both reports.

## Results
| Result | Meaning |
|---|---|
| LEAK | Account A or B read the other's resource, or a visitor with no login read either one |
| PASS | Each account read only its own resource, and a visitor read neither |
| INCONCLUSIVE | A test account couldn't read even its own resource, so nothing could be proven |

Exit codes: 0 pass, 1 leak, 2 setup problem, 3 inconclusive.

## Not covered
Writing, updating or deleting another account's resource; GraphQL or RPC/action endpoints; file downloads; WebSocket/realtime channels; ID guessing beyond the two IDs given; resources not listed in the config. Say this in every report. Never call the result a penetration test or say the app is "secure".
