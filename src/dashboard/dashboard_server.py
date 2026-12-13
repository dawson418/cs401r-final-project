"""Serve the dashboard: `python src/dashboard/dashboard_server.py` (fake data) or `--source live` (deployed tables).

  --source fake   invented data, no AWS needed (default)
  --source live   reads the gateway's DynamoDB event table and the daily monitoring reports in S3
                  (read access; the approve/undo buttons also write to the gateway table)

It binds to 127.0.0.1 by default. The page and every read are open to whoever can reach the port, so
keep it on localhost or behind an SSH/SSM tunnel. Approve and undo need the token in the
`X-Dashboard-Token` header when one is set (`--token-file`, or the DASHBOARD_TOKEN variable); the page
asks for it once and keeps it in memory only.
"""

import argparse
import hmac
import json
import os
import socketserver
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "gateway"))  # stores.py lives with the gateway

import dashboard_api  # noqa: E402

STATIC = Path(__file__).parent / "static"
MAX_BODY = 8192
CACHE_S = 15


class S3Reports:
    """Daily monitoring reports from S3, cached briefly so one page load is not many reads."""

    def __init__(self, bucket, prefix="monitoring/daily/", client=None, clock=time.time):
        import boto3
        self.bucket, self.prefix, self.clock = bucket, prefix, clock
        self.client = client or boto3.client("s3")
        self._cache = {}

    def get(self, day):
        hit = self._cache.get(day)
        if hit and self.clock() - hit[0] < 300:
            return hit[1]
        try:
            body = self.client.get_object(Bucket=self.bucket, Key=f"{self.prefix}event_date={day}/report.json")["Body"].read()
            report = json.loads(body)
        except self.client.exceptions.NoSuchKey:
            report = None
        self._cache[day] = (self.clock(), report)
        return report


def file_scenarios(path, since=None):
    """The latest scenario results. With `since`, a file written before it is ignored, so a clean start shows no
    results until the suite is run again."""
    def read():
        try:
            if since is not None and Path(path).stat().st_mtime < since:
                return None
            return json.loads(Path(path).read_text())
        except (OSError, ValueError):
            return None
    return read


def parse_since(text, now=None):
    """'now', or an ISO time such as 2026-12-13T21:00:00Z (UTC unless an offset is given). Returns epoch seconds."""
    if text == "now":
        return time.time() if now is None else now
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def build_dashboard(args):
    since = parse_since(args.since) if getattr(args, "since", None) else None
    if args.source == "fake":
        import fake_data
        store, reports, scenarios = fake_data.build()
        return dashboard_api.Dashboard(store, reports, scenarios, since=since)
    import stores
    scenarios = file_scenarios(args.scenario_results, since) if args.scenario_results else None
    return dashboard_api.Dashboard(stores.DynamoStore(args.table), S3Reports(args.bucket), scenarios, since=since)


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]


def make_handler(dashboard, token):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # keep request lines (they can carry IPs in queries) out of the log
            sys.stderr.write("dashboard: %s %s\n" % (self.command, urlsplit(self.path).path))

        def _send(self, status, body, content_type="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parts = urlsplit(self.path)
            if parts.path in ("/", "/index.html"):
                return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
            if parts.path == "/api/config":
                return self._send(200, {"write_requires_token": bool(token)})
            query = {k: v[0] for k, v in parse_qs(parts.query).items()}
            self._api("GET", parts.path, query, {})

        def do_POST(self):
            parts = urlsplit(self.path)
            if token and not hmac.compare_digest(self.headers.get("X-Dashboard-Token", ""), token):
                return self._send(401, {"error": "token required"})
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self._send(413, {"error": "body too large"})
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._send(400, {"error": "invalid JSON"})
            if not isinstance(body, dict):
                return self._send(400, {"error": "expected a JSON object"})
            self._api("POST", parts.path, {}, body)

        def _api(self, method, path, query, body):
            try:
                status, payload = dashboard.route(method, path, query, body)
            except Exception as exc:  # a broken source must not kill the page
                sys.stderr.write(f"dashboard: error {type(exc).__name__}: {exc}\n")
                status, payload = 502, {"error": "data source unavailable"}
            self._send(status, payload)

    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", choices=("fake", "live"), default="fake")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8780)
    parser.add_argument("--table", default="swarmwatch-dev-gateway", help="live: the gateway DynamoDB table")
    parser.add_argument("--bucket", default=os.environ.get("BUCKET", ""), help="live: the data bucket holding monitoring reports")
    parser.add_argument("--scenario-results", help="live: JSON written by run_scenarios.py --out")
    parser.add_argument("--since", help="hide events logged before this: 'now' (start from a blank page) or an ISO time such as "
                                        "2026-12-13T21:00:00Z. Nothing is deleted; the daily reports are unaffected")
    parser.add_argument("--token-file", help="file holding the token that approve/undo need (default: DASHBOARD_TOKEN)")
    args = parser.parse_args(argv)
    token = Path(args.token_file).read_text().strip() if args.token_file else os.environ.get("DASHBOARD_TOKEN", "")
    if args.source == "live" and not args.bucket:
        parser.error("--source live needs --bucket (or the BUCKET variable)")
    server = _Server((args.host, args.port), make_handler(build_dashboard(args), token))
    print(f"dashboard ({args.source} data) on http://{args.host}:{args.port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
