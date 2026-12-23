#!/usr/bin/env python3
"""Read-only check: can one account of a REST API read another account's resource by ID?

Sends only GET requests, using tokens you capture yourself from your own browser session
(DevTools -> Application/Storage, or Network tab). Never asks for a password or a secret key.
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,62}$")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
PATH_RE = re.compile(r"\{id\}")
ENV = ["IDOR_A_TOKEN", "IDOR_B_TOKEN"]


class Stop(Exception):
    """Setup problem: nothing can be concluded."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would resend the Authorization/Cookie header to the redirect target.
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def http_get(url, headers, attempts=3):
    """Return (status, raw_bytes). Retries 429, 5xx and network errors."""
    last = "no response"
    for attempt in range(attempts):
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with OPENER.open(request, timeout=15) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            if error.code != 429 and error.code < 500:
                return error.code, error.read()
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


def looks_like_data(status, parsed):
    """A 2xx response whose body is a non-empty object or array counts as 'returned the resource'."""
    if not (200 <= status < 300):
        return False
    if isinstance(parsed, dict):
        return bool(parsed)
    if isinstance(parsed, list):
        return len(parsed) > 0
    return False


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

    header = str(config.get("auth_header", "Authorization"))
    fmt = str(config.get("auth_format", "Bearer {token}"))
    if "{token}" not in fmt:
        raise Stop("auth_format must contain '{token}'")

    resources = config.get("resources")
    if not isinstance(resources, list) or not resources:
        raise Stop("config has no resources: nothing to test")
    for resource in resources:
        if not isinstance(resource, dict) or not NAME.match(str(resource.get("name", ""))):
            raise Stop(f"bad resource entry: {resource!r}")
        path = str(resource.get("path", ""))
        if len(PATH_RE.findall(path)) != 1:
            raise Stop(f"resource {resource['name']}: path must contain exactly one '{{id}}'")
        a_id, b_id = str(resource.get("a_id", "")), str(resource.get("b_id", ""))
        if not a_id or not b_id:
            raise Stop(f"resource {resource['name']}: set both a_id and b_id")
        if a_id == b_id:
            raise Stop(f"resource {resource['name']}: a_id and b_id must differ")

    return url, header, fmt, resources, bool(config.get("check_anonymous", True))


def headers_for(header, fmt, token):
    return {header: fmt.format(token=token)} if token else {}


def fetch(url, path, resource_id, header, fmt, token):
    target = url + path.replace("{id}", urllib.parse.quote(resource_id, safe=""))
    status, raw = http_get(target, headers_for(header, fmt, token))
    return status, looks_like_data(status, _json(raw))


def check_resource(url, header, fmt, resource, tokens):
    path = resource["path"]
    a_id, b_id = resource["a_id"], resource["b_id"]
    leaks, gaps = [], []

    # Controls: each account must be able to read its own resource, or a later "denied" proves nothing.
    status, data = fetch(url, path, a_id, header, fmt, tokens["A"])
    if not data:
        gaps.append(f"account A cannot read its own resource ({a_id}, HTTP {status}): check a_id/token")
    status, data = fetch(url, path, b_id, header, fmt, tokens["B"])
    if not data:
        gaps.append(f"account B cannot read its own resource ({b_id}, HTTP {status}): check b_id/token")

    status, data = fetch(url, path, b_id, header, fmt, tokens["A"])
    if data:
        leaks.append(f"account A can read account B's resource ({b_id}, HTTP {status})")
    status, data = fetch(url, path, a_id, header, fmt, tokens["B"])
    if data:
        leaks.append(f"account B can read account A's resource ({a_id}, HTTP {status})")

    if leaks:
        return "LEAK", leaks + gaps
    if gaps:
        return "INCONCLUSIVE", gaps
    return "PASS", ["each account can read only its own resource"]


def check_anonymous(url, header, fmt, resource):
    for resource_id in (resource["a_id"], resource["b_id"]):
        status, data = fetch(url, resource["path"], resource_id, header, fmt, None)
        if data:
            return [f"visitor with no login can read this resource ({resource_id}, HTTP {status})"]
    return []


def render(url, results):
    lines = ["# IDOR check: can one account read another account's resource by ID?", "",
             f"- Target: {urllib.parse.urlparse(url).netloc}",
             "| Resource | Result | Details |", "|---|---|---|"]
    lines += [f"| {name} | {verdict} | {'; '.join(notes)} |" for name, verdict, notes in results]
    lines += ["", "## Not tested",
              "- Writing, updating or deleting another account's resource",
              "- Resources, paths or query parameters not listed above",
              "- GraphQL, RPC/action endpoints, file downloads, WebSocket or realtime channels",
              "- Numeric-ID guessing/enumeration beyond the two IDs given",
              "", "A PASS covers only the reads above. This is not a penetration test.", ""]
    return "\n".join(lines)


def run(args):
    if not args.i_have_permission:
        raise Stop("add --i-have-permission: only test apps you own or have written permission to test")
    missing = [name for name in ENV if not os.environ.get(name)]
    if missing:
        raise Stop(f"missing environment variables: {', '.join(missing)}")
    token_a, token_b = os.environ["IDOR_A_TOKEN"], os.environ["IDOR_B_TOKEN"]
    if token_a == token_b:
        raise Stop("IDOR_A_TOKEN and IDOR_B_TOKEN must be different accounts' tokens")

    url, header, fmt, resources, check_anon = load_config(args.config)
    tokens = {"A": token_a, "B": token_b}

    results = []
    for resource in resources:
        verdict, notes = check_resource(url, header, fmt, resource, tokens)
        if check_anon and verdict != "LEAK":
            anon_leaks = check_anonymous(url, header, fmt, resource)
            if anon_leaks:
                verdict, notes = "LEAK", notes + anon_leaks
        results.append((resource["name"], verdict, notes))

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
    return 3 if "INCONCLUSIVE" in verdicts else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("config", help="JSON file with url, auth_header/auth_format and resources")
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
