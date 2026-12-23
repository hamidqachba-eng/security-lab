#!/usr/bin/env python3
"""Read-only check: can one Supabase user (or a visitor) see another user's rows?

Sends only GET requests to tables (plus one password login per test account).
It downloads the owner column only, never the rest of a row.
"""
import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
ENV = ["SUPABASE_PUBLISHABLE_KEY", "TLC_A_EMAIL", "TLC_A_PASSWORD",
       "TLC_B_EMAIL", "TLC_B_PASSWORD"]


class Stop(Exception):
    """Setup problem: nothing can be concluded."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would resend the Authorization header to the redirect target.
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def http(method, url, headers, body=None, attempts=3):
    """Return (status, parsed_json_or_None). Retries 429, 5xx and network errors."""
    data = json.dumps(body).encode() if body is not None else None
    last = "no response"
    for attempt in range(attempts):
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with OPENER.open(request, timeout=15) as response:
                return response.status, _json(response.read())
        except urllib.error.HTTPError as error:
            if error.code != 429 and error.code < 500:
                return error.code, _json(error.read())
            last = f"HTTP {error.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last = str(getattr(error, "reason", error))
        if attempt < attempts - 1:
            time.sleep(2 ** attempt)
    raise Stop(f"server unreachable after {attempts} attempts: {last}")


def _json(raw):
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None


def jwt_role(token):
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("role")
    except (IndexError, ValueError, AttributeError):
        return None


def load_config(path):
    try:
        with open(path, encoding="utf-8") as handle:
            config = json.load(handle)
    except (OSError, ValueError) as error:
        raise Stop(f"cannot read config: {error}") from None
    if not isinstance(config, dict):
        raise Stop("config must be a JSON object")
    url = str(config.get("url", "")).rstrip("/")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS):
        raise Stop("url must be https (http is allowed for localhost only)")
    tables = config.get("tables")
    if not isinstance(tables, list) or not tables:
        raise Stop("config has no tables: nothing to test")
    for table in tables:
        if not isinstance(table, dict) or not NAME.match(str(table.get("name", ""))):
            raise Stop(f"bad table entry: {table!r}")
        if not table.get("public") and not NAME.match(str(table.get("owner", ""))):
            raise Stop(f"table {table['name']}: set 'owner' (the user-id column) or 'public': true")
    if all(table.get("public") for table in tables):
        raise Stop("every table is marked public: nothing to test")
    return url, tables


def login(url, key, label, email, password):
    status, body = http("POST", f"{url}/auth/v1/token?grant_type=password",
                        {"apikey": key, "Content-Type": "application/json"},
                        {"email": email, "password": password})
    try:
        token, user_id = body["access_token"], body["user"]["id"]
    except (TypeError, KeyError):
        # error_code is a fixed label such as invalid_credentials, never user data.
        code = str(body.get("error_code", "")) if isinstance(body, dict) else ""
        reason = f", {code}" if NAME.match(code) else ""
        raise Stop(f"login failed for user {label} (HTTP {status}{reason})") from None
    if jwt_role(token) == "service_role":
        raise Stop("test account has the service_role: it bypasses RLS")
    return token, user_id


def read(url, key, table, owner, token=None, filters=None):
    """Return ('rows', n) | ('denied', 0) | ('error', message)."""
    query = {"select": owner, "limit": "20", **(filters or {})}
    headers = {"apikey": key}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    status, body = http("GET", f"{url}/rest/v1/{table}?{urllib.parse.urlencode(query)}", headers)
    if status in (200, 206) and isinstance(body, list):
        return "rows", len(body)
    code = body.get("code") if isinstance(body, dict) else None
    if status in (401, 403) and code == "42501":  # Postgres: permission denied
        return "denied", 0
    return "error", f"HTTP {status} {code or ''}".strip()


def check_table(url, key, table, users):
    """Return (verdict, notes). Verdict: LEAK, PASS, INCONCLUSIVE, ERROR."""
    name, owner = table["name"], table["owner"]
    leaks, gaps, errors = [], [], []

    state, value = read(url, key, name, owner)
    if state == "rows" and value:
        leaks.append(f"a visitor with no login can read rows (at least {value})")
    elif state == "error":
        errors.append(f"visitor read: {value}")

    for label, (token, user_id) in users.items():
        # Control: without rows of their own, an empty result proves nothing.
        state, value = read(url, key, name, owner, token, {owner: f"eq.{user_id}"})
        if state == "error":
            errors.append(f"user {label} own rows: {value}")
        elif not (state == "rows" and value):
            gaps.append(f"user {label} has no readable row of their own: add one and rerun")
        state, value = read(url, key, name, owner, token, {owner: f"neq.{user_id}"})
        if state == "rows" and value:
            leaks.append(f"user {label} can read other users' rows (at least {value})")
        elif state == "error":
            errors.append(f"user {label} others' rows: {value}")

    if leaks:
        return "LEAK", leaks + gaps + errors
    if errors:
        return "ERROR", errors + gaps
    if gaps:
        return "INCONCLUSIVE", gaps
    return "PASS", ["visitor and both users see no rows of others"]


def render(url, results):
    lines = ["# Permissions check: who can read what", "",
             f"- Target: {urllib.parse.urlparse(url).netloc}",
             f"- Date (UTC): {datetime.now(UTC):%Y-%m-%d %H:%M}", "",
             "| Table | Result | Details |", "|---|---|---|"]
    lines += [f"| {name} | {verdict} | {'; '.join(notes)} |" for name, verdict, notes in results]
    lines += ["", "## Not tested",
              "- Writing, updating or deleting other users' rows",
              "- Tables not listed above, views, database functions (RPC), Storage, Edge Functions, Realtime",
              "- Your own server API routes, team/organisation roles, column-level grants",
              "- Rows whose owner column is empty, when read by a signed-in user",
              "", "A PASS covers only the reads above. This is not a penetration test.", ""]
    return "\n".join(lines)


def run(args):
    if not args.i_have_permission:
        raise Stop("add --i-have-permission: only test apps you own or have written permission to test")
    missing = [name for name in ENV if not os.environ.get(name)]
    if missing:
        raise Stop(f"missing environment variables: {', '.join(missing)}")
    key, a_email, a_password, b_email, b_password = (os.environ[name] for name in ENV)
    if key.startswith("sb_secret_") or jwt_role(key) == "service_role":
        raise Stop("that is a secret/service_role key: it bypasses RLS. Use the publishable key")
    if a_email.strip().lower() == b_email.strip().lower():
        raise Stop("accounts A and B must be different users")
    url, tables = load_config(args.config)
    users = {"A": login(url, key, "A", a_email, a_password),
             "B": login(url, key, "B", b_email, b_password)}
    if users["A"][1] == users["B"][1]:
        raise Stop("accounts A and B resolve to the same user id")

    results = []
    for table in tables:
        if table.get("public"):
            results.append((table["name"], "SKIPPED", ["declared public in config"]))
        else:
            results.append((table["name"], *check_table(url, key, table, users)))

    report = render(url, results)
    print(report)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(report)
        except OSError as error:
            raise Stop(f"cannot write report: {error}") from None
    verdicts = {verdict for _, verdict, _ in results}
    if "LEAK" in verdicts:
        return 1
    return 3 if verdicts & {"ERROR", "INCONCLUSIVE"} else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("config", help="JSON file with url and tables")
    parser.add_argument("--out", help="also write the report to this file")
    parser.add_argument("--i-have-permission", action="store_true",
                        help="confirm you own the app or have written permission")
    try:
        return run(parser.parse_args(argv))
    except Stop as error:
        print(f"STOPPED: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
