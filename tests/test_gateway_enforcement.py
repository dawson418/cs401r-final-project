"""Unit tests for gateway enforcement (SPLIT.md D4) and the scenarios it must satisfy. No AWS access needed."""

import json

import pytest

import enforcement
import mcp_server
import scoring
import stores

TOKEN = "unit-test-token"
RESEARCH = "198.51.100.0/24"
AUTH = {"authorization": f"Bearer {TOKEN}"}


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class CountingScorer:
    """Wraps another scorer and counts calls."""

    def __init__(self, inner):
        self.inner, self.calls = inner, 0

    def score(self, row):
        self.calls += 1
        return self.inner.score(row)


class Raises:
    def __init__(self, error):
        self.error = error

    def score(self, row):
        raise self.error


class Fixed:
    def __init__(self, **fields):
        self.fields = fields

    def score(self, row):
        return scoring.FakeScorer._decision(row["source_ip"], **self.fields)


def make(scorer=None, defer=None, **settings):
    clock = Clock()
    store = stores.MemoryStore(clock=clock)
    scorer = CountingScorer(scorer or scoring.FakeScorer(research_ips=RESEARCH))
    config = enforcement.Settings(token=TOKEN, **settings)
    return enforcement.Gateway(store, scorer, config, defer=defer, clock=clock), store, scorer, clock


def rpc(method, params=None, request_id=1):
    message = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        message["id"] = request_id
    if params is not None:
        message["params"] = params
    return json.dumps(message).encode()


def post(gw, ip, body, headers=None, path="/mcp"):
    return gw.handle(ip, "POST", path, headers or {}, body)


def recon(gw, ip):
    """The real honeypot recon sequence: probe the paths, initialize, initialized, tools/list."""
    out = [gw.handle(ip, "GET", "/sse", {}, b"")]
    out.append(post(gw, ip, rpc("initialize", {"protocolVersion": "2025-03-26"})))
    out.append(post(gw, ip, rpc("notifications/initialized", request_id=None)))
    out.append(post(gw, ip, rpc("tools/list", request_id=2)))
    return out


def types(store, ip=None):
    return [e["type"] for e in store.events("2027-01-15") if ip in (None, e["ip"])]


def exploit(path="../../etc/passwd"):
    return rpc("tools/call", {"name": "read_file", "arguments": {"path": path}}, request_id=9)


# ── scenario 1: probe, then exploit from the same IP ────────────────────────
def test_scenario_1_recon_is_blocked_and_the_exploit_is_refused():
    gw, store, scorer, _ = make()
    responses = recon(gw, "203.0.113.7")
    assert responses[0].status == 404                       # /sse probe is only rate-limited at first
    assert [r.status for r in responses[1:]] == [403, 403, 403]   # blocked as soon as it initializes
    scored_before_exploit = scorer.calls
    refused = post(gw, "203.0.113.7", exploit())
    assert refused.status == 403
    assert scorer.calls == scored_before_exploit            # answered from the cache, no model call
    assert "blocked" in types(store, "203.0.113.7")
    assert "payload_block" not in types(store, "203.0.113.7")   # the ML stopped it, not the backstop


# ── scenario 2: same behavior from a different IP ───────────────────────────
def test_scenario_2_a_new_ip_with_the_same_behavior_is_blocked_by_behavior_not_by_list():
    gw, store, scorer, _ = make()
    recon(gw, "203.0.113.7")
    assert store.get_decision("203.0.113.8") is None        # B was never on any list
    assert [r.status for r in recon(gw, "203.0.113.8")][1:] == [403, 403, 403]
    event = next(e for e in store.events("2027-01-15") if e["ip"] == "203.0.113.8" and e["type"] == "blocked")
    assert event["cached"] is False and event["decision"]["attacker_type"] == "mcp_reconnaissance"


# ── scenario 3: direct exploit, never seen before ───────────────────────────
def test_scenario_3_direct_exploit_is_refused_by_the_payload_check():
    gw, store, _, _ = make()
    response = post(gw, "203.0.113.50", exploit())
    assert response.status == 403
    kinds = types(store, "203.0.113.50")
    assert "payload_block" in kinds and "blocked" not in kinds
    event = next(e for e in store.events("2027-01-15") if e["type"] == "payload_block")
    assert event["categories"] == ["path_traversal"]


def test_scenario_3_a_clean_unauthenticated_tool_call_is_refused_by_authentication():
    gw, store, _, _ = make()
    body = rpc("tools/call", {"name": "run_report", "arguments": {"name": "revenue", "period": "2026-09"}})
    assert post(gw, "203.0.113.51", body).status == 401
    assert "auth_denied" in types(store, "203.0.113.51")


# ── scenario 4: a legitimate authenticated client is never blocked ──────────
def test_scenario_4_authenticated_client_is_never_blocked_even_from_a_blocked_ip():
    gw, store, scorer, _ = make()
    recon(gw, "203.0.113.7")                                # the IP is now blocked for 24 hours
    assert post(gw, "203.0.113.7", rpc("tools/list"), headers={"x": "y"}).status == 403
    calls = scorer.calls
    listed = post(gw, "203.0.113.7", rpc("tools/list"), headers=AUTH)
    assert listed.status == 200 and len(listed.json()["result"]["tools"]) == 3
    assert scorer.calls == calls                            # the model is never consulted for them


def test_scenario_4_a_full_legitimate_session_works_end_to_end():
    gw, store, scorer, _ = make()
    ip = "192.0.2.10"
    assert post(gw, ip, rpc("initialize", {"protocolVersion": "2025-06-18"}), AUTH).status == 200
    assert post(gw, ip, rpc("notifications/initialized", request_id=None), AUTH).status == 202
    call = rpc("tools/call", {"name": "read_file", "arguments": {"path": "reports/q3-summary.txt"}}, request_id=3)
    reply = post(gw, ip, call, AUTH).json()
    assert "Q3 Summary" in reply["result"]["content"][0]["text"]
    assert scorer.calls == 0


def test_authenticated_clients_still_go_through_the_payload_check():
    gw, store, _, _ = make()
    assert post(gw, "192.0.2.10", exploit(), AUTH).status == 403
    assert "payload_block" in types(store, "192.0.2.10")


# ── scenario 5: a known research scanner is allowed and the owner is told ───
def test_scenario_5_research_scanner_is_allowed_and_the_owner_is_notified():
    gw, store, _, _ = make()
    responses = recon(gw, "198.51.100.20")
    assert 403 not in [r.status for r in responses]
    decision = next(e for e in store.events("2027-01-15") if e["type"] == "decision" and e["decision"]["notify"] == "mcp_owner")
    assert decision["decision"]["action"] == "allow" and decision["decision"]["attacker_type"] == "research_scanner"


# ── scenario 6: very unusual behavior goes to a human, not to a block ──────
def test_scenario_6_unusual_behavior_is_queued_for_review_not_blocked():
    gw, store, _, _ = make()
    statuses = [gw.handle("203.0.113.90", "GET", f"/probe-{i}", {}, b"").status for i in range(70)]
    assert 403 not in statuses
    assert "review_queued" in types(store, "203.0.113.90")
    assert "blocked" not in types(store, "203.0.113.90")


# ── caching, slow scoring, rate limits, allowlist ───────────────────────────
def test_non_block_decisions_are_cached_briefly_and_rescored_when_activity_changes():
    gw, store, scorer, clock = make()
    gw.handle("203.0.113.60", "GET", "/", {}, b"")
    gw.handle("203.0.113.60", "GET", "/", {}, b"")
    assert scorer.calls == 1                                # same behavior: served from cache
    gw.handle("203.0.113.60", "GET", "/mcp", {}, b"")
    assert scorer.calls == 2                                # first MCP request: scored again
    clock.t += 61
    gw.handle("203.0.113.60", "GET", "/", {}, b"")
    assert scorer.calls == 3                                # cache entry expired


def test_blocks_stay_cached_for_a_day_then_expire():
    gw, store, scorer, clock = make()
    recon(gw, "203.0.113.7")
    clock.t += 86_000
    assert post(gw, "203.0.113.7", rpc("ping")).status == 403
    clock.t += 500
    assert store.get_decision("203.0.113.7") is None


def test_a_slow_endpoint_never_holds_a_request_up_and_the_next_one_is_enforced():
    deferred = []
    gw, store, _, _ = make(scorer=Raises(scoring.ScoreTimeout("ReadTimeoutError")),
                           defer=lambda ip, row: deferred.append((ip, row)))
    response = post(gw, "203.0.113.70", rpc("initialize"))
    assert response.status == 401                           # passed through to the server (which wants a token)
    assert len(deferred) == 1 and "score_timeout" in types(store)
    ip, row = deferred[0]                                   # the background job finishes later
    ctx = {"ip": ip, "method": "POST", "path": "/mcp", "request_id": "bg", "now": 1_800_000_000.0, "day": "2027-01-15"}
    gw.apply_decision(ctx, scoring.FakeScorer._decision(ip, attacker_type="mcp_reconnaissance", action="block",
                                                        threat_level=4, confidence=0.94), row)
    assert post(gw, "203.0.113.70", rpc("ping")).status == 403


def test_a_scoring_error_fails_open_and_is_logged():
    gw, store, _, _ = make(scorer=Raises(scoring.ScoreError("ModelError")))
    assert post(gw, "203.0.113.71", rpc("initialize")).status == 401
    assert "score_error" in types(store)


def test_rate_limit_decisions_throttle_after_the_limit():
    gw, store, _, _ = make(scorer=Fixed(attacker_type="web_scanner", action="rate_limit", threat_level=3),
                           rate_limit=3)
    statuses = [gw.handle("203.0.113.80", "GET", "/", {}, b"").status for _ in range(5)]
    assert statuses == [404, 404, 404, 429, 429]
    refused = gw.handle("203.0.113.80", "GET", "/", {}, b"")
    assert refused.headers["retry-after"] == "60"


def test_allowlisted_ips_skip_scoring_but_not_the_payload_check():
    gw, store, scorer, _ = make(allowlist=(enforcement.ipaddress.ip_network("192.0.2.0/24"),))
    assert recon(gw, "192.0.2.99")[1].status == 401
    assert scorer.calls == 0
    assert post(gw, "192.0.2.99", exploit()).status == 403


def test_unknown_attacker_types_and_manual_blocks_are_not_enforced_automatically():
    gw, store, _, _ = make(scorer=Fixed(attacker_type="quantum_squid", action="block", threat_level=5))
    assert gw.handle("203.0.113.81", "GET", "/", {}, b"").status == 404
    assert "review_queued" in types(store, "203.0.113.81")
    gw, store, _, _ = make(scorer=Fixed(attacker_type="exploitation_attempt", action="block", auto=False, threat_level=5))
    assert gw.handle("203.0.113.82", "GET", "/", {}, b"").status == 404
    assert "review_queued" in types(store, "203.0.113.82")


def test_refusals_reveal_nothing_about_the_model():
    gw, _, _, _ = make()
    recon(gw, "203.0.113.7")
    body = post(gw, "203.0.113.7", rpc("ping")).json()
    assert set(body) == {"error", "request_id"} and body["error"] == "forbidden"


def test_policy_table():
    p = enforcement.policy
    assert p({"action": "allow", "attacker_type": "research_scanner"}) == ("allow", False)
    assert p({"action": "block", "attacker_type": "mass_port_scanner", "auto": True}) == ("block", False)
    assert p({"action": "block", "attacker_type": "mass_port_scanner", "auto": False}) == ("monitor", True)
    assert p({"action": "block", "attacker_type": "something_new"}) == ("monitor", True)
    assert p({"action": "explode", "attacker_type": "web_scanner"}) == ("monitor", True)
    assert p({"action": "allow", "attacker_type": None, "found": False}) == ("allow", False)


def test_feature_row_uses_only_what_a_gateway_can_see():
    counters = {"requests": 4, "with_body": 3, "body_bytes": 400, "mcp_requests": 4, "mcp_initialize": 1,
                "mcp_tools_list": 1, "mcp_tools_call": 0, "distinct_paths": 3, "distinct_agents": 1,
                "first_seen": 100.0, "last_seen": 112.5}
    row = enforcement.build_feature_row("203.0.113.7", "2027-01-15", counters, {"f_mean_src_ttl": 64})
    assert row["f_mcp_initialize"] == 1 and row["f_active_span_s"] == 12.5 and row["f_share_with_data"] == 0.75
    assert row["f_mean_src_ttl"] == 64                      # a configured stand-in survives
    assert "f_tcp_window" not in row                        # fingerprint features are not invented


def test_review_events_log_the_behavior_evidence_and_group_summary_but_no_address_or_text():
    class Rich(Fixed):
        def score(self, row):
            decision = super().score(row)
            return {**decision, "group": "s1-5", "group_summary": "A summary of the group."}
    gw, store, _, _ = make(scorer=Rich(attacker_type="new_pattern", action="monitor", notify="analyst_review", threat_level=2))
    gw.handle("203.0.113.91", "GET", "/probe", {}, b"")
    event = next(e for e in store.events("2027-01-15") if e["type"] == "review_queued")
    assert event["decision"]["group"] == "s1-5" and event["decision"]["group_summary"] == "A summary of the group."
    assert event["enforced_action"] == "monitor"
    evidence = event["evidence"]
    assert evidence["f_sessions"] >= 1 and all(isinstance(v, (int, float, str)) for v in evidence.values())
    assert "203.0.113.91" not in json.dumps(evidence) and "/probe" not in json.dumps(evidence)


def test_review_events_include_the_session_rows_when_the_front_end_supplies_them():
    gw, store, _, _ = make(scorer=Fixed(attacker_type="new_pattern", action="monitor", notify="analyst_review", threat_level=2))
    gw.session_source = lambda ip, day: {"total": 3, "rows": [{"ts": "10:00:00", "proto": "udp", "dst_port": 5060}]}
    gw.handle("203.0.113.92", "GET", "/x", {}, b"")
    event = next(e for e in store.events("2027-01-15") if e["type"] == "review_queued")
    assert event["sessions"] == {"total": 3, "rows": [{"ts": "10:00:00", "proto": "udp", "dst_port": 5060}]}
    # a failing source must not stop the review item
    gw2, store2, _, _ = make(scorer=Fixed(attacker_type="new_pattern", action="monitor", notify="analyst_review", threat_level=2))
    def broken(ip, day):
        raise RuntimeError("boom")
    gw2.session_source = broken
    gw2.handle("203.0.113.93", "GET", "/x", {}, b"")
    event2 = next(e for e in store2.events("2027-01-15") if e["type"] == "review_queued")
    assert "sessions" not in event2
