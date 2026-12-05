#!/usr/bin/env python3
"""Day-1 check: can our GreyNoise key read sensor sessions?

Calls GET /v3/sessions for the last N hours (page_size=1), prints the HTTP
status and the SHAPE of the response (field names, not values), and saves one
record to .secrets/schema_sample.json for inspection.

The API key comes from $GREYNOISE_API_KEY or, if unset, from the Secrets
Manager secret that Terraform created (via the aws CLI).

Exit codes: 0 ok, 1 request failed, 2 no key.
The deployed project account has confirmed v3 access with the `key` header. It
remains configurable for troubleshooting: --header key | Authorization ...
"""

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

ENV_DIR = "infrastructure/environments/dev"


def get_key():
    key = os.environ.get("GREYNOISE_API_KEY", "").strip()
    if key:
        return key
    try:
        arn = subprocess.check_output(
            ["terraform", "-chdir=" + ENV_DIR, "output", "-raw", "greynoise_secret_arn"],
            text=True,
        ).strip()
        value = subprocess.check_output(
            ["aws", "secretsmanager", "get-secret-value", "--secret-id", arn,
             "--query", "SecretString", "--output", "text"],
            text=True,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""
    try:
        parsed = json.loads(value)
        if isinstance(parsed, dict):
            return str(parsed.get("api_key") or parsed.get("key") or "").strip()
    except ValueError:
        pass
    return value


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=float, default=6)
    ap.add_argument("--header", default="key", help="auth header name (default: key)")
    ap.add_argument("--scope", default="workspace", choices=["workspace", "demo"])
    args = ap.parse_args()

    key = get_key()
    if not key:
        print("No API key. Run `make set-key` or export GREYNOISE_API_KEY.")
        return 2

    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=args.hours)
    params = {
        "start_time": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end_time": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope": args.scope,
        "page": 1,
        "page_size": 1,
    }
    url = "https://api.greynoise.io/v3/sessions?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={args.header: key, "Accept": "application/json"})
    print("GET /v3/sessions  header=%s  window=%s -> %s" % (args.header, params["start_time"], params["end_time"]))

    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            status, body = resp.status, resp.read()
    except urllib.error.HTTPError as err:
        status, body = err.code, err.read()
    except urllib.error.URLError as err:
        print("Network error:", err.reason)
        return 1

    print("HTTP", status)
    try:
        payload = json.loads(body)
    except ValueError:
        print("Non-JSON body:", body[:300])
        return 1

    if status != 200:
        print("Body:", json.dumps(payload)[:400])
        hints = {
            401: "Unauthorized: wrong key or wrong header name. Try --header Authorization or check the key.",
            403: "Forbidden: invalid key or plan limitation (workspace scope needs the Sensors entitlement).",
            429: "Rate limited: wait and retry.",
        }
        print(hints.get(status, ""))
        return 1

    top = list(payload.keys()) if isinstance(payload, dict) else ["<list>"]
    print("Top-level fields:", top)
    records = []
    if isinstance(payload, list):
        records = payload
    elif isinstance(payload, dict):
        for value in payload.values():
            if isinstance(value, list):
                records = value
                break
    print("Records on page 1:", len(records))
    if records:
        print("Record fields:", sorted(records[0].keys()) if isinstance(records[0], dict) else type(records[0]))
        os.makedirs(".secrets", exist_ok=True)
        with open(".secrets/schema_sample.json", "w") as handle:
            json.dump(records[0], handle, indent=2)
        print("Saved one record to .secrets/schema_sample.json (gitignored).")
    else:
        print("API access works but no sessions in this window yet "
              "(sensor needs a device profile and some time).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
