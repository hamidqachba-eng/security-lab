# 08 — IDOR scan (generic REST API)

Can one logged-in account of your API read another account's resource just by changing an
ID? That's the exact bug behind OWASP's #1 risk, Broken Access Control. This logs in as two
accounts (using tokens you captured yourself) and as a visitor with no token at all, then
asks each one for the other's resource. Read-only. Python 3 standard library only.

**Only run it on an app you own or have written permission to test.**

## Use

1. Log in as two different test accounts in your own browser. For each, open DevTools ->
   Network, find a request the app makes to read its own data, and copy the exact value of
   its `Authorization` (or `Cookie`) header.
2. Write `idor-scan.json` — the path must contain exactly one `{id}`:

```json
{"url": "https://your-app.example.com",
 "auth_header": "Authorization",
 "auth_format": "Bearer {token}",
 "resources": [{"name": "basket", "path": "/rest/basket/{id}", "a_id": "3", "b_id": "7"}],
 "check_anonymous": true}
```

   `a_id`/`b_id` are IDs you already know belong to account A and account B respectively
   (e.g. account A's own basket id). For a cookie-based app, use
   `"auth_header": "Cookie", "auth_format": "token={token}"` instead.

3. In your own terminal set `IDOR_A_TOKEN` and `IDOR_B_TOKEN`. Never paste a token into chat
   or a prompt — tokens are bearer credentials, not passwords, but they work just as well
   for an attacker.
4. Run `python3 idor_scan.py idor-scan.json --i-have-permission --out report.md`

Exit codes: `0` pass, `1` leak, `2` setup problem, `3` inconclusive (a control check failed,
so nothing could be proven either way — fix the config, don't read this as a pass).
The folder is also an agent skill (`SKILL.md`).

## Does not cover

Writing, updating or deleting another account's resource; GraphQL or RPC/action endpoints;
file downloads; WebSocket/realtime channels; ID guessing beyond the two IDs you give it;
resources or query parameters not listed in the config. A PASS does not mean the app is
secure.

## Tests

The tests run a tiny built-in HTTP server (stdlib only, no external app needed) with a
deliberately vulnerable version and a fixed version, plus a "half-fixed" server that
isolates accounts from each other but still forgets to require a token at all — proving the
anonymous-access check is a separate, necessary test, not redundant with the cross-account
one.

```bash
python3 -m pytest tests/ -v
```

## Want it run for you?

Fixed-price check with a written report: hamidqachba@gmail.com
