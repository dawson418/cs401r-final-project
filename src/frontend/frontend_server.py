"""The front end: capture, session tracking and enforcement in one process.

    visitors -> [ packet capture (all packets) ] -> flow tracker  --\
             -> [ HTTP listener ] -> attach request to its connection -> Gateway (cache, policy, payload
                                                                          check, demo MCP server)

The same `Gateway` as the Lambda version does the deciding and the enforcing (src/gateway/enforcement.py).
What differs is the row it scores: instead of counters only, the row is built from the packets and connections
this host actually saw (src/frontend/row_builder.py), so TTL, the TCP values, source-port behavior, port
shares and the rest match what the model was trained on. The organization name goes in the row as `ctx_org`;
the endpoint turns it into the four owner features.

Two ways to run it (Linux, needs CAP_NET_RAW for the capture; see docs/07_frontend.md):

    # behind nginx (the deployed shape): nginx listens on the public ports and proxies to this process
    python src/frontend/frontend_server.py --behind-proxy --ports 8080 --local-ip <this host's private IP>

    # directly on the public ports (local testing)
    python src/frontend/frontend_server.py --ports 9001,9002,9009 --local-ip <this host's private IP>
"""

import argparse
import hmac
import ipaddress
import json
import logging
import os
import secrets
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "gateway"))

import enforcement  # noqa: E402
import local_server  # noqa: E402
import scoring  # noqa: E402
import stores  # noqa: E402
from flow_tracker import FlowTracker  # noqa: E402

LOG = logging.getLogger("frontend")


class OrgResolver:
    """Organization name for a visitor IP, in the same spelling the honeypot data uses (`sourcemetadata.org`).

    Only a fixed table for now (`ORG_OVERRIDES_JSON`, CIDR -> name). The endpoint turns a name into owner
    features only if the name is in the model's owner map, so a lookup service must return GreyNoise-style
    names; that source is an open decision (docs/07_frontend.md).
    """

    def __init__(self, overrides=None):
        self.table = [(ipaddress.ip_network(cidr, strict=False), org) for cidr, org in (overrides or {}).items()]
        self.pinned = {}          # exact IP -> name, set at run time by the demo reset call

    def pin(self, ip, org):
        """Pretend one address belongs to `org` (None removes the pin). Demo use only; see /__demo/reset."""
        if org:
            self.pinned[ip] = org
        else:
            self.pinned.pop(ip, None)

    def lookup(self, ip):
        if ip in self.pinned:
            return self.pinned[ip]
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((org for network, org in self.table if address in network), None)


PROXY_HEADERS = ("x-frontend-client-ip", "x-frontend-client-port", "x-frontend-server-port")


def resolve_client(peer_ip, peer_port, local_port, headers, behind_proxy):
    """Who the visitor is: (ip, port, local port).

    Direct mode: the TCP peer. Behind nginx: the peer is nginx on this machine, and the visitor's address and port
    come from the headers nginx sets. Those headers are trusted only when the peer is the loopback address, and
    nginx overwrites any copy a visitor sends.
    """
    if behind_proxy and peer_ip in ("127.0.0.1", "::1"):
        try:
            ip = str(ipaddress.ip_address(headers["x-frontend-client-ip"]))
            return ip, int(headers["x-frontend-client-port"]), int(headers["x-frontend-server-port"])
        except (KeyError, ValueError):
            pass
    return peer_ip, peer_port, local_port


class FrontEnd:
    def __init__(self, gateway, tracker, resolver=None, log_rows=False):
        self.gateway, self.tracker, self.resolver, self.log_rows = gateway, tracker, resolver or OrgResolver(), log_rows
        gateway.row_source = self._row
        gateway.session_source = tracker.session_rows

    def _row(self, ip, day, counters):
        row = self.tracker.row_for(ip, day, org=self.resolver.lookup(ip))
        if self.log_rows and row is not None:      # diagnostics (LOG_ROWS=1): feature values only, never the address
            LOG.info("scored row: %s", json.dumps({k: v for k, v in row.items() if k not in ("source_ip", "ip")}, sort_keys=True))
        return row

    def reset_visitor(self, ip, headers, body):
        """POST /__demo/reset (demo token required): forget the caller (its cached decision, counters and captured
        flows) and optionally pin a stand-in organization name, e.g. {"org": "Censys, Inc."}, so a scenario can
        be rerun from a clean start. Acts on the address the request came from, or on one named as {"ip": ...}."""
        token = self.gateway.settings.token
        given = headers.get("authorization", "")
        if not token or not hmac.compare_digest(given, f"Bearer {token}"):
            return enforcement.Response(401, {"content-type": "application/json"}, b'{"error": "demo token required"}')
        try:
            org = (json.loads(body or b"{}") or {}).get("org")
        except ValueError:
            return enforcement.Response(400, {"content-type": "application/json"}, b'{"error": "bad JSON"}')
        target = self._target(ip, (json.loads(body or b"{}") or {}).get("ip"))
        if target is None:
            return enforcement.Response(400, {"content-type": "application/json"}, b'{"error": "bad ip"}')
        ip = target
        day = stores.utc_day(time.time())
        self.gateway.store.clear_ip(ip, day)
        forgotten = self.tracker.forget(ip)
        self.resolver.pin(ip, org if isinstance(org, str) else None)
        LOG.info("demo reset for one visitor (%d IP-days of captures dropped)", forgotten)
        return enforcement.Response(200, {"content-type": "application/json"},
                                    json.dumps({"reset": True, "org": org if isinstance(org, str) else None}).encode())

    @staticmethod
    def _target(caller, asked):
        """The address a demo call acts on: the caller, or another address named in the call (token already checked)."""
        if asked in (None, ""):
            return caller
        try:
            return str(ipaddress.ip_address(asked))
        except ValueError:
            return None

    def who_am_i(self, ip, headers):
        token = self.gateway.settings.token
        if not token or not hmac.compare_digest(headers.get("authorization", ""), f"Bearer {token}"):
            return enforcement.Response(401, {"content-type": "application/json"}, b'{"error": "demo token required"}')
        return enforcement.Response(200, {"content-type": "application/json"}, json.dumps({"ip": ip}).encode())

    def read_decision(self, ip, headers, query=""):
        """GET /__demo/decision (demo token required): the caller's cached decision, if any. It does not score,
        count as a visit or change anything, so a scenario can see what the scan watcher decided about a source
        that never sent a request."""
        token = self.gateway.settings.token
        if not token or not hmac.compare_digest(headers.get("authorization", ""), f"Bearer {token}"):
            return enforcement.Response(401, {"content-type": "application/json"}, b'{"error": "demo token required"}')
        asked = urllib.parse.parse_qs(query).get("ip", [None])[0]
        ip = self._target(ip, asked)
        if ip is None:
            return enforcement.Response(400, {"content-type": "application/json"}, b'{"error": "bad ip"}')
        decision = self.gateway.store.get_decision(ip)
        shown = None if decision is None else {
            "action": enforcement.policy(decision)[0], "review": enforcement.policy(decision)[1],
            "threat_level": decision.get("threat_level"), "attacker_group": decision.get("attacker_group"),
            "attacker_type": decision.get("attacker_type"), "decided_by": decision.get("decided_by"),
            "confidence": decision.get("confidence"), "unusualness": decision.get("unusualness"),
            "notify": decision.get("notify")}
        return enforcement.Response(200, {"content-type": "application/json"}, json.dumps({"decision": shown}).encode())

    def handle(self, ip, port, local_port, method, path, headers, body, query=""):
        if method == "GET" and path == "/__demo/whoami":
            return self.who_am_i(ip, headers)
        if method == "GET" and path == "/__demo/decision":
            return self.read_decision(ip, headers, query)
        if method == "POST" and path == "/__demo/reset":
            return self.reset_visitor(ip, headers, body)
        matched = self.tracker.attach_http(ip, port, local_port, path, body, method=method,
                                           user_agent=headers.get("user-agent"), content_type=headers.get("content-type"))
        if not matched:
            LOG.warning("request from a connection the capture did not see; its network values are unmeasured")
        return self.gateway.handle(ip, method, path, headers, body)


def make_frontend_server(frontend, host, port, behind_proxy=False):
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def _serve(self):
            length = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(length) if length else b""
            headers = {k.lower(): v for k, v in self.headers.items()}
            ip, visitor_port, local_port = resolve_client(self.client_address[0], self.client_address[1],
                                                          self.server.server_address[1], headers, behind_proxy)
            for name in PROXY_HEADERS:        # the gateway should never see these
                headers.pop(name, None)
            response = frontend.handle(ip, visitor_port, local_port, self.command,
                                       self.path.split("?", 1)[0], headers, body, query=self.path.partition("?")[2])
            self.send_response(response.status)
            for name, value in response.headers.items():
                self.send_header(name, value)
            self.send_header("content-length", str(len(response.body)))
            self.end_headers()
            self.wfile.write(response.body)

        do_GET = do_POST = do_DELETE = do_PUT = do_OPTIONS = _serve

        def log_message(self, format, *args):
            pass

    return local_server._Server((host, port), Handler)


def build(args, env=None):
    env = os.environ if env is None else env
    token = env.get("DEMO_TOKEN") or secrets.token_urlsafe(24)
    scorer = (scoring.FakeScorer() if env.get("SCORER", "fake") == "fake"
              else scoring.SageMakerScorer(env.get("ENDPOINT_NAME", "swarmwatch-dev-threat")))
    store = stores.DynamoStore(env["TABLE_NAME"]) if env.get("TABLE_NAME") else stores.MemoryStore()
    gateway = enforcement.Gateway(store, scorer, enforcement.Settings.from_env(token, env))
    tracker = FlowTracker(args.local_ip)
    resolver = OrgResolver(json.loads(env.get("ORG_OVERRIDES_JSON") or "{}"))
    return FrontEnd(gateway, tracker, resolver, log_rows=env.get("LOG_ROWS") == "1"), token


WARM_ROW = {"source_ip": "192.0.2.254"}      # an inert address (TEST-NET-1); its decision is thrown away


def warm_up(scorer, attempts=6, pause_s=5.0, sleep=time.sleep):
    """Score one inert row so the serverless endpoint is loaded. A cold endpoint fails its first calls, and the
    gateway lets a request through when scoring fails, so an unwarmed demo would not block anything.
    Returns True once a call succeeds."""
    for attempt in range(attempts):
        try:
            scorer.score(dict(WARM_ROW))
            return True
        except (scoring.ScoreTimeout, scoring.ScoreError) as exc:
            LOG.info("endpoint not ready yet (%s), attempt %d of %d", type(exc).__name__, attempt + 1, attempts)
            sleep(pause_s)
    return False


def _keep_warm_loop(scorer, stop, every_s=240.0):
    warm_up(scorer)
    while not stop.wait(every_s):
        warm_up(scorer, attempts=2, pause_s=3.0)


def _watch_loop(watcher, stop, every_s=10.0):
    while not stop.wait(every_s):
        try:
            watcher.tick()
        except Exception:  # the watcher must never take the server down
            LOG.exception("scan watcher tick failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ports", default="9001", help="comma-separated listening ports")
    parser.add_argument("--host", default=None, help="bind address (default 0.0.0.0, or 127.0.0.1 behind nginx)")
    parser.add_argument("--behind-proxy", action="store_true",
                        help="nginx is in front: bind to loopback and read the visitor's address and port from nginx's headers")
    parser.add_argument("--local-ip", action="append", required=True, help="this host's IP(s), to tell inbound from outbound")
    parser.add_argument("--interface", default=None, help="capture interface (default: all)")
    parser.add_argument("--no-capture", action="store_true", help="serve without packet capture (values stay unmeasured)")
    parser.add_argument("--keep-warm-s", type=float, default=240.0,
                        help="score an inert row this often so the serverless endpoint stays loaded (0 turns it off)")
    parser.add_argument("--watch-mode", choices=("off", "log", "enforce"), default="log",
                        help="score visitors who never send a request: log only (default), or also block at the firewall")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    frontend, token = build(args)
    if not os.environ.get("DEMO_TOKEN"):
        print(f"bearer token for this run: {token}", file=sys.stderr)
    stop = threading.Event()
    if not args.no_capture:
        import capture
        sock = capture.open_packet_socket(args.interface)
        threading.Thread(target=capture.capture_loop, args=(sock, frontend.tracker, stop), daemon=True).start()
    if not args.no_capture and args.watch_mode != "off":
        import scan_watcher
        blocker = scan_watcher.FirewallBlocker()
        if args.watch_mode == "enforce":
            blocker.setup()
        watcher = scan_watcher.ScanWatcher(frontend.gateway, frontend.tracker, frontend.resolver, blocker,
                                           mode=args.watch_mode, local_ips=args.local_ip)
        threading.Thread(target=_watch_loop, args=(watcher, stop), daemon=True).start()
    if args.keep_warm_s > 0 and not isinstance(frontend.gateway.scorer, scoring.FakeScorer):
        threading.Thread(target=_keep_warm_loop, args=(frontend.gateway.scorer, stop, args.keep_warm_s), daemon=True).start()
    host = args.host or ("127.0.0.1" if args.behind_proxy else "0.0.0.0")
    servers = [make_frontend_server(frontend, host, int(p), args.behind_proxy) for p in args.ports.split(",")]
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"front end listening on {args.ports} (capture {'off' if args.no_capture else 'on'})", file=sys.stderr)
    try:
        servers[0].serve_forever()
    finally:
        stop.set()


if __name__ == "__main__":
    main()
