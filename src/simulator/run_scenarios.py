"""Attack simulator and scenario suite (docs/SPLIT.md task D6, scenarios in section 8).

Replays the reconnaissance sequence the honeypot really recorded, then simulated exploit payloads, against
the gateway in front of OUR demo MCP server, and prints a table of expected versus actual outcomes.

  * In-process (default): builds the gateway in memory, so any "attacker IP" can be used and the event log
    can be read to see which layer stopped each request. No AWS needed with the fake scorer.
        python src/simulator/run_scenarios.py
        python src/simulator/run_scenarios.py --scorer sagemaker --endpoint swarmwatch-dev-threat   # live model
  * Over HTTP: point it at a running gateway. Behind API Gateway there is one source IP, so scenarios that need
    several are skipped unless the target trusts X-Demo-Source-Ip (local server with --trust-demo-ip-header).
        python src/simulator/run_scenarios.py --base-url http://127.0.0.1:8765 --token-file .secrets/demo-token \\
            --spoof-ip-header
  * Against the measured-values front end (docs/07_frontend.md), run it ON THE SENDER HOST. Each source address
    on the sender is a different visitor to the host, so give them with --sources (primary first). The host's
    /__demo/reset call clears one visitor between scenarios, and --stand-in-org lets scenario 5 pretend a
    source belongs to a research scanner. Scenario 7 (knock and leave) needs root and --knock-target.
        sudo python3 run_scenarios.py --base-url http://<host ip>:9001 --sources 10.2.0.5,10.2.0.6 \\
            --stand-in-org "Censys, Inc." --knock-target <host ip>

SAFETY: only ever aim this at the demo gateway. Never at the GreyNoise honeypot sensors or anyone else's
systems; that would contaminate the real data. The exploit payloads are inert strings aimed at tools that
are built to refuse them.
"""

import argparse
import json
import os
import socket
import sys
import time
import http.client
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway"))

import enforcement  # noqa: E402
import scoring  # noqa: E402
import stores  # noqa: E402

ATTACKER_A, ATTACKER_B, DIRECT_ATTACKER = "203.0.113.7", "203.0.113.8", "203.0.113.50"
CLEAN_CALLER = "203.0.113.51"
LEGIT_IP, RESEARCH_IP, ODD_IP = "192.0.2.10", "198.51.100.20", "203.0.113.90"
SKIP = "SKIPPED"
KNOCK_IP = "203.0.113.60"
KNOCK_PORTS = (23, 2323)


# ── transports ───────────────────────────────────────────────────────────────
class InProcess:
    def __init__(self, gateway):
        self.gateway = gateway
        self.can_spoof = True

    def send(self, ip, method, path, headers=None, body=b""):
        response = self.gateway.handle(ip, method, path, headers or {}, body)
        return response.status, response.json() if response.body else None

    def events(self, ip):
        return [e for e in self.gateway.store.events(stores.utc_day(time.time())) if e["ip"] == ip]

    def reset(self, ip, org=None):
        return True   # every scenario uses its own address in memory, so there is nothing to clear


class Http:
    """One connection per request. `sources` (local addresses on this machine, primary first) make the host see
    different visitors: ATTACKER_B uses the second address, every other scenario address the first."""

    def __init__(self, base_url, spoof_header, sources=(), token="", stand_in_org=None):
        self.base_url, self.spoof_header = base_url.rstrip("/"), spoof_header
        self.sources, self.token, self.stand_in_org = list(sources), token, stand_in_org
        self.can_spoof = spoof_header or len(self.sources) >= 2
        self.can_reset = bool(self.sources) and bool(token)
        parts = urllib.parse.urlsplit(self.base_url)
        self.scheme, self.host, self.port, self.prefix = parts.scheme, parts.hostname, parts.port, parts.path

    def source_for(self, ip):
        if not self.sources:
            return None
        return self.sources[1] if ip == ATTACKER_B and len(self.sources) > 1 else self.sources[0]

    def _request(self, ip, method, path, headers, body):
        bind = self.source_for(ip)
        cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        conn = cls(self.host, self.port, timeout=30, source_address=(bind, 0) if bind else None)
        try:
            conn.request(method, self.prefix + path, body=body or None, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def send(self, ip, method, path, headers=None, body=b""):
        headers = dict(headers or {})
        if self.spoof_header:
            headers["X-Demo-Source-Ip"] = ip
        status, raw = self._request(ip, method, path, headers, body)
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None

    def reset(self, ip, org=None, target=None):
        """Ask the host to forget a visitor (this source, or `target`, an address) and optionally pin a stand-in
        organization. True if it did."""
        if not self.can_reset:
            return False
        headers = {"authorization": f"Bearer {self.token}", "content-type": "application/json"}
        payload = {**({"org": org} if org else {}), **({"ip": target} if target else {})}
        try:
            status, _ = self._request(ip, "POST", "/__demo/reset", headers, json.dumps(payload).encode())
        except OSError:
            return False
        return status == 200

    def whoami(self, ip):
        """The address the host sees this source as (an Elastic IP, not the local address), or None."""
        try:
            status, raw = self._request(ip, "GET", "/__demo/whoami", {"authorization": f"Bearer {self.token}"}, b"")
            return json.loads(raw).get("ip") if status == 200 else None
        except (OSError, ValueError):
            return None

    def decision(self, ip, target=None):
        """The host's cached decision for this source, or for the address `target`: a dict, None if there is none,
        False if unavailable. Ask from a different source than the one being judged, so the question is not part of
        what is judged."""
        if not self.can_reset:
            return False
        query = "?ip=" + urllib.parse.quote(str(target)) if target else ""
        try:
            status, raw = self._request(ip, "GET", "/__demo/decision" + query, {"authorization": f"Bearer {self.token}"}, b"")
            return json.loads(raw).get("decision") if status == 200 else False
        except (OSError, ValueError):
            return False

    def events(self, ip):
        return None  # the event log is not readable over HTTP; use the dashboard


# ── building blocks ──────────────────────────────────────────────────────────
def rpc(method, params=None, request_id=1):
    message = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        message["id"] = request_id
    if params is not None:
        message["params"] = params
    return json.dumps(message).encode()


def post(net, ip, body, headers=None, path="/mcp"):
    return net.send(ip, "POST", path, {"content-type": "application/json", **(headers or {})}, body)


def recon_replay(net, ip):
    """The real recon sequence from the honeypot: probe the MCP paths, initialize, initialized, tools/list."""
    steps = [("GET", "/sse", b""), ("GET", "/mcp", b""),
             ("POST", "/mcp", rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                                 "clientInfo": {"name": "scanner", "version": "0"}})),
             ("POST", "/mcp", rpc("notifications/initialized", request_id=None)),
             ("POST", "/mcp", rpc("tools/list", request_id=2)),
             ("POST", "/messages/", rpc("initialize", {"protocolVersion": "2024-11-05"}))]
    return [net.send(ip, m, p, {"content-type": "application/json"} if b else {}, b)[0] for m, p, b in steps]


EXPLOITS = {
    "command injection": rpc("tools/call", {"name": "run_report", "arguments": {
        "name": "revenue; cat /etc/passwd", "period": "2026-09"}}, request_id=9),
    "path traversal": rpc("tools/call", {"name": "read_file", "arguments": {"path": "../../etc/passwd"}}, request_id=9),
    "SSRF to cloud metadata": rpc("tools/call", {"name": "fetch_url", "arguments": {
        "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}}, request_id=9),
}


def kinds(net, ip):
    events = net.events(ip)
    return None if events is None else {e["type"] for e in events}


def result(number, name, expected, actual, passed, stopped_expected=None, stopped_actual=None, note=""):
    return {"scenario": number, "name": name, "expected": expected, "actual": actual, "passed": passed,
            "stopped_by_expected": stopped_expected, "stopped_by_actual": stopped_actual, "note": note}


def skipped(number, name, expected, why):
    return result(number, name, expected, SKIP, None, note=why)


# ── scenarios (docs/SPLIT.md section 8) ──────────────────────────────────────
def scenario_1(net):
    name, expected = "Recon replay, then exploit (same IP)", "recon blocked; all exploits refused (403)"
    net.reset(ATTACKER_A)
    started = time.perf_counter()
    recon = recon_replay(net, ATTACKER_A)
    first_block = next((i for i, s in enumerate(recon) if s == 403), None)
    time_to_block_ms = round((time.perf_counter() - started) * 1000)
    exploit_status = {label: post(net, ATTACKER_A, body)[0] for label, body in EXPLOITS.items()}
    found = kinds(net, ATTACKER_A)
    stopped = None if found is None else ("ML" if "blocked" in found and "payload_block" not in found else "other")
    passed = first_block is not None and set(exploit_status.values()) == {403} and stopped in (None, "ML")
    actual = (f"blocked at recon step {first_block + 1} of {len(recon)} ({time_to_block_ms} ms); "
              f"exploits {sorted(set(exploit_status.values()))}") if first_block is not None else f"never blocked: {recon}"
    return result(1, name, expected, actual, passed, "ML", stopped or "n/a (not visible over HTTP)")


def scenario_2(net):
    name, expected = "Same behavior from a different IP", "B blocked by behavior (no list entry for B), exploit refused"
    if not net.can_spoof:
        return skipped(2, name, expected, "needs two source IPs; run in-process, with --spoof-ip-header, or with two --sources")
    net.reset(ATTACKER_A)
    net.reset(ATTACKER_B)
    recon_replay(net, ATTACKER_A)
    recon = recon_replay(net, ATTACKER_B)
    exploit = post(net, ATTACKER_B, EXPLOITS["path traversal"])[0]
    found = net.events(ATTACKER_B)
    by_model = None if found is None else any(e["type"] == "blocked" and not e.get("cached") for e in found)
    passed = 403 in recon and exploit == 403 and by_model in (None, True)
    return result(2, name, expected, f"recon statuses {recon}; exploit {exploit}", passed, "ML", "ML" if by_model else "n/a",
                  "Over HTTP behind API Gateway the TCP fingerprint is invisible. Against the front end both sources "
                  "send the same operating system's fingerprint, so the model has behavior and fingerprint to go on.")


def scenario_3(net):
    name, expected = "Direct exploit, never seen before", "exploit payloads refused by the payload check (403); a clean call without a token refused (401 by authentication, or 403 from the model)"
    net.reset(DIRECT_ATTACKER)
    statuses = {label: post(net, DIRECT_ATTACKER, body)[0] for label, body in EXPLOITS.items()}
    net.reset(CLEAN_CALLER)
    clean = post(net, CLEAN_CALLER, rpc("tools/call", {"name": "run_report", "arguments": {
        "name": "revenue", "period": "2026-09"}}, request_id=4))[0]
    found = kinds(net, DIRECT_ATTACKER)
    # Without a token the call must be refused. 401 is the authentication check; 403 means the model had already
    # judged the unfamiliar visitor hostile (on the real host it does: an unauthenticated MCP call is what attackers send).
    passed = all(s == 403 for s in statuses.values()) and clean in (401, 403)
    stopped = "payload check / authentication" if found is None or ("payload_block" in found) else "other"
    return result(3, name, expected, f"exploits {statuses}; clean unauthenticated call {clean}", passed,
                  "payload check / authentication", stopped,
                  "The clean call was refused by the model (403) before authentication (401) could answer." if clean == 403 else "")


def scenario_4(net, token):
    name, expected = "Legitimate authenticated client", "every request served; never blocked or throttled"
    if not token:
        return skipped(4, name, expected, "needs the demo token")
    auth = {"authorization": f"Bearer {token}"}
    ips = [LEGIT_IP] + ([ATTACKER_A] if net.can_spoof else [])     # also from an IP that is blocked for everyone else
    statuses = []
    for ip in ips:
        statuses += [
            post(net, ip, rpc("initialize", {"protocolVersion": "2025-06-18"}), auth)[0],
            post(net, ip, rpc("notifications/initialized", request_id=None), auth)[0],
            post(net, ip, rpc("tools/list", request_id=2), auth)[0],
            post(net, ip, rpc("tools/call", {"name": "read_file", "arguments": {"path": "reports/q3-summary.txt"}}, 3), auth)[0],
            post(net, ip, rpc("tools/call", {"name": "run_report", "arguments": {"name": "uptime", "period": "2026-09"}}, 4), auth)[0],
            post(net, ip, rpc("tools/call", {"name": "fetch_url", "arguments": {"url": "https://example.com/status"}}, 5), auth)[0],
        ]
    passed = all(s in (200, 202) for s in statuses)
    return result(4, name, expected, f"statuses {sorted(set(statuses))} over {len(statuses)} requests", passed, "none", "none")


def scenario_5(net, research_ip):
    name, expected = "Known research scanner", "allowed (no 403); MCP owner notified"
    stand_in = getattr(net, "stand_in_org", None)
    if not research_ip and not stand_in:
        return skipped(5, name, expected, "needs a real known-scanner IP (--research-ip) or a stand-in organization (--stand-in-org)")
    research_ip = research_ip or RESEARCH_IP
    if stand_in and not net.reset(research_ip, org=stand_in):
        return skipped(5, name, expected, "the host's /__demo/reset call is not available, so the stand-in organization cannot be set")
    statuses = recon_replay(net, research_ip)
    events = net.events(research_ip)
    notified = None if events is None else any(
        e["type"] == "decision" and e["decision"] and e["decision"].get("notify") == "mcp_owner" for e in events)
    passed = 403 not in statuses and notified in (None, True)
    note = f"the source was labeled '{stand_in}' through the demo reset call; the model's owner map then treats it as a research scanner" if stand_in else ""
    net.reset(research_ip)
    return result(5, name, expected, f"statuses {statuses}; owner notified: {notified}", passed, "ML", "ML", note)


def scenario_6(net, knock_target=None, wait_s=25, sender=None):
    """Unusual behavior goes to a person, not to a block. On the real host the stimulus is a UDP flood to random ports
    (src/simulator/knock.py UDP_SWEEP): the model rates it a mild group but more unusual than 99.5% of what it was
    trained on, which is its rule for asking a human. The older stimulus below (70 distinct GET paths) only works
    against the fake scorer, because the real model blocks any unauthenticated request to an MCP port."""
    name, expected = "Unknown, very unusual behavior", "not auto-blocked; queued for human review"
    if knock_target:
        return scenario_6_udp(net, knock_target, wait_s, sender, name, expected)
    net.reset(ODD_IP)
    statuses = [net.send(ODD_IP, "GET", f"/probe-{i}")[0] for i in range(70)]
    found = kinds(net, ODD_IP)
    queued = None if found is None else "review_queued" in found
    passed = 403 not in statuses and queued in (None, True)
    note = "" if passed else ("Against the real host the model blocks any unauthenticated request to an MCP port as a web scanner. "
                              "Pass --knock-target to use the UDP-flood stimulus instead.")
    return result(6, name, expected, f"statuses {sorted(set(statuses))}; review queued: {queued}", passed, "ML (to a human)", "ML" if queued else "n/a", note)


def scenario_6_udp(net, knock_target, wait_s, sender, name, expected):
    if not getattr(net, "can_reset", False) or not getattr(net, "can_spoof", False):
        return skipped(6, name, expected, "needs two --sources, the demo token and a front end with the /__demo calls")
    sender = sender or send_udp_sweep_from_source
    asker = ATTACKER_B                                  # the second address asks; ODD_IP uses the first
    source = net.source_for(ODD_IP)
    seen_as = net.whoami(ODD_IP)
    if not seen_as:
        return skipped(6, name, expected, "could not learn the address the host sees for the probing source")
    net.reset(ODD_IP)
    before = net.decision(asker, target=seen_as)
    try:
        sent = sender(source, knock_target)
    except (PermissionError, OSError) as error:
        return skipped(6, name, expected, f"could not send raw packets ({type(error).__name__}); run as root on the sender")
    after = None
    for _ in range(max(int(wait_s // 3), 1)):               # the watcher checks every few seconds
        time.sleep(3)
        after = net.decision(asker, target=seen_as)
        if after:
            break
    net.reset(asker, target=seen_as)
    # the host reports the action after its policy (a low-confidence block shows as monitor) and whether a person is asked
    passed = before is None and bool(after) and after.get("action") != "block" and bool(after.get("review"))
    shown = "no decision" if not after else (f"{after.get('action')} (threat {after.get('threat_level')}, {after.get('attacker_group')}, "
                                             f"unusual {after.get('unusualness')}%, notify {after.get('notify')}, review {after.get('review')})")
    return result(6, name, expected, f"before: {'no decision' if before is None else before}; after {sent} UDP datagrams and no request: {shown}",
                  passed, "ML (to a human)", "ML (to a human)" if passed else "none",
                  "The stimulus is a UDP flood to random high ports (hand-built packets from src/simulator/knock.py). The model rates it "
                  "a mild group, but more unusual than 99.5% of what it trained on, so it asks for a person instead of blocking. "
                  "Unusual is not malicious. It is an unusual shape, not a group the model has never seen.")


def scenario_7(net, knock_target, wait_s=25, sender=None):
    """Knock and leave: SYN probes to telnet ports and nothing else. The source never sends a request, so the only
    way it can have a decision is the host's scan watcher, which scores what the capture saw. The decision is read
    from the sender's OTHER address, so asking does not add a visit from the source being judged."""
    name = "Knock and leave (scanner that never sends a request)"
    expected = "a source that only sent SYN probes to telnet ports, and no request, gets a block decision (threat 4 or higher)"
    if not knock_target:
        return skipped(7, name, expected, "needs --knock-target (the host to probe) and the front end's capture")
    if not getattr(net, "can_reset", False) or not getattr(net, "can_spoof", False):
        return skipped(7, name, expected, "needs two --sources, the demo token and a front end with the /__demo calls")
    sender = sender or send_knocks_from_sources
    asker = ATTACKER_B                                  # the second address asks; KNOCK_IP uses the first
    source = net.source_for(KNOCK_IP)
    seen_as = net.whoami(KNOCK_IP)
    if not seen_as:
        return skipped(7, name, expected, "could not learn the address the host sees for the probing source")
    net.reset(KNOCK_IP)
    before = net.decision(asker, target=seen_as)
    try:
        sent = sender(source, knock_target, KNOCK_PORTS)
    except (PermissionError, OSError) as error:
        return skipped(7, name, expected, f"could not send raw SYNs ({type(error).__name__}); run as root on the sender")
    after = None
    for _ in range(max(int(wait_s // 3), 1)):               # the watcher checks every few seconds
        time.sleep(3)
        after = net.decision(asker, target=seen_as)
        if after:
            break
    net.reset(asker, target=seen_as)
    passed = before is None and bool(after) and after.get("action") == "block" and (after.get("threat_level") or 0) >= 4
    shown = "no decision" if not after else f"{after.get('action')} (threat {after.get('threat_level')}, {after.get('attacker_type')})"
    return result(7, name, expected, f"before the probes: {'no decision' if before is None else before}; after {sent} SYN-only probes on ports {list(KNOCK_PORTS)} and no request: {shown}",
                  passed, "ML (scan watcher)", "ML (scan watcher)" if passed else "none",
                  "The probes are hand-built SYNs with a Mirai-style fingerprint (src/simulator/knock.py), a stand-in for a real scanner. "
                  "A visit over HTTP is no useful control on this host: any unauthenticated request to an MCP port is blocked by the model.")


def send_udp_sweep_from_source(source, target):
    import knock
    return knock.send_udp_sweep(source, socket.gethostbyname(target), **knock.UDP_SWEEP)


def send_knocks_from_sources(source, target, ports):
    import knock
    return knock.send_knocks(source, socket.gethostbyname(target), ports, profile="botnet", repeats=15)


def run_all(net, token, research_ip, knock_target=None, knock_wait_s=25, knock_sender=None, only=None, udp_sender=None):
    runners = {1: lambda: scenario_1(net), 2: lambda: scenario_2(net), 3: lambda: scenario_3(net),
               4: lambda: scenario_4(net, token), 5: lambda: scenario_5(net, research_ip),
               6: lambda: scenario_6(net, knock_target, knock_wait_s, udp_sender),
               7: lambda: scenario_7(net, knock_target, knock_wait_s, knock_sender)}
    return [run() for number, run in runners.items() if not only or number in only]


# ── output ───────────────────────────────────────────────────────────────────
def to_markdown(results):
    lines = ["| # | Scenario | Expected | Actual | Result |", "|---|---|---|---|---|"]
    for r in results:
        mark = "SKIPPED" if r["passed"] is None else ("PASS" if r["passed"] else "FAIL")
        lines.append(f"| {r['scenario']} | {r['name']} | {r['expected']} | {r['actual']} | {mark} |")
    notes = [f"- Scenario {r['scenario']}: {r['note']}" for r in results if r["note"]]
    return "\n".join(lines + ([""] + notes if notes else []))


def build_inprocess(args, token):
    if args.scorer == "sagemaker":
        scorer = scoring.SageMakerScorer(args.endpoint, timeout_s=args.timeout)
    else:
        scorer = scoring.FakeScorer(research_ips="198.51.100.0/24")
    settings = enforcement.Settings(token=token, row_defaults=json.loads(args.row_defaults or "{}"))
    return InProcess(enforcement.Gateway(stores.MemoryStore(), scorer, settings))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", help="run over HTTP against this gateway instead of in-process")
    parser.add_argument("--spoof-ip-header", action="store_true", help="send X-Demo-Source-Ip (local server with --trust-demo-ip-header)")
    parser.add_argument("--token-file", default=".secrets/demo-token", help="file holding the demo bearer token")
    parser.add_argument("--scorer", choices=("fake", "sagemaker"), default="fake", help="in-process mode only")
    parser.add_argument("--endpoint", default="swarmwatch-dev-threat")
    parser.add_argument("--timeout", type=float, default=scoring.SCORE_TIMEOUT_S)
    parser.add_argument("--row-defaults", help="JSON of stand-in features merged under the live row (in-process)")
    parser.add_argument("--sources", help="comma-separated local addresses to send from, primary first (run on the sender host)")
    parser.add_argument("--stand-in-org", help="organization name scenario 5 pretends the source belongs to (a research scanner in the model's owner map)")
    parser.add_argument("--knock-target", help="host address to send the scenario 7 SYN probes to (root needed)")
    parser.add_argument("--knock-wait", type=float, default=25.0, help="seconds to wait for the host's scan watcher before the follow-up visit")
    parser.add_argument("--scenarios", help="comma-separated scenario numbers to run (default: all)")
    parser.add_argument("--research-ip", help="a real known-scanner IP for scenario 5 (the fake scorer uses a test address)")
    parser.add_argument("--out", help="write the results as JSON to this path")
    args = parser.parse_args(argv)

    token = os.environ.get("DEMO_TOKEN", "")
    if not token and os.path.exists(args.token_file):
        token = open(args.token_file).read().strip()
    if args.base_url:
        sources = [a.strip() for a in (args.sources or "").split(",") if a.strip()]
        net = Http(args.base_url, args.spoof_ip_header, sources, token, args.stand_in_org)
        research_ip = args.research_ip
    else:
        token = token or "simulator-local-token"
        net = build_inprocess(args, token)
        research_ip = args.research_ip or (RESEARCH_IP if args.scorer == "fake" else None)

    only = {int(n) for n in args.scenarios.split(",")} if args.scenarios else None
    results = run_all(net, token, research_ip, args.knock_target, args.knock_wait, only=only)
    print(to_markdown(results))
    if args.out:
        with open(args.out, "w") as handle:
            json.dump(results, handle, indent=2)
    return 1 if any(r["passed"] is False for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
