"""Dashboard backend and server (src/dashboard), run against the fake data and an in-memory store."""

import json
import threading
from datetime import datetime, timezone
from http.client import HTTPConnection

import pytest

import dashboard_api
import dashboard_server
import fake_data
import stores

NOW = datetime(2026, 12, 13, 15, 30, tzinfo=timezone.utc)


def make():
    store, reports, scenarios = fake_data.build(NOW)
    store.clock = lambda: NOW.timestamp()
    return store, dashboard_api.Dashboard(store, reports, scenarios, clock=lambda: NOW.timestamp())


def test_overview_counts_match_the_event_log():
    store, dash = make()
    events = store.events("2026-12-13", 1000)
    tiles = dash.overview()["tiles"]
    assert tiles["attackers_stopped"] == len({e["ip"] for e in events if e["type"] in ("blocked", "payload_block")})
    assert tiles["requests_refused"] == sum(e["type"] in ("blocked", "payload_block", "rate_limited") for e in events)
    assert tiles["legitimate_served"] == sum(e["type"] == "served" for e in events)
    assert tiles["review_queue"] == 3 and tiles["scoring_failures"] == 1


def test_overview_hourly_adds_up_to_the_tiles():
    _, dash = make()
    data = dash.overview()
    assert len(data["hourly"]) == 24
    assert sum(h["stopped"] for h in data["hourly"]) == data["tiles"]["requests_refused"]
    assert sum(h["passed"] for h in data["hourly"]) == data["tiles"]["legitimate_served"]


def test_overview_for_an_empty_day_is_zeroes_not_an_error():
    _, dash = make()
    data = dash.overview("2026-01-01")
    assert data["tiles"]["visitors_scored"] == 0 and data["tiles"]["requests_refused"] == 0


def test_groups_come_from_the_latest_report_with_the_playbook_response():
    _, dash = make()
    data = dash.groups()
    assert data["event_date"] == "2026-12-13" and len(data["groups"]) == 8
    by_name = {g["name"]: g for g in data["groups"]}
    assert by_name["Residential botnet propagation"]["response"] == "block"
    assert by_name["Research scanners (published ranges)"]["response"] == "allow"
    assert by_name["Web path scanners"]["response"] == "monitor"      # threat 3 is watched, not slowed (the model's playbook)
    assert abs(sum(g["share"] for g in data["groups"]) - 1) < 0.01
    assert [g["ip_days"] for g in data["groups"]] == sorted((g["ip_days"] for g in data["groups"]), reverse=True)


def test_groups_include_recent_new_pattern_briefs_and_live_groups():
    _, dash = make()
    data = dash.groups()
    assert len(data["briefs"]) == 1 and data["briefs"][0]["day"] == "2026-12-04"
    assert "ip" not in json.dumps(data["briefs"]).lower().replace("ip_days", "")  # briefs carry no addresses
    assert data["live"] and all(g["visitors"] > 0 for g in data["live"])


def test_groups_without_any_report_is_empty_not_an_error():
    store = stores.MemoryStore()
    dash = dashboard_api.Dashboard(store, fake_data.DictReports({}), None, clock=lambda: NOW.timestamp())
    assert dash.groups()["groups"] == [] and dash.impact()["series"] == []


def test_review_queue_and_approve_removes_the_item():
    store, dash = make()
    item = dash.review_queue()["items"][0]
    status, body = dash.review(item["request_id"], item["ip"], "approve", "tester")
    assert status == 200 and body["ok"]
    assert item["request_id"] not in {i["request_id"] for i in dash.review_queue()["items"]}
    logged = [e for e in store.events("2026-12-13", 1000) if e["type"] == "review_approved"]
    assert logged and logged[0]["reviewer"] == "tester" and logged[0]["ip"] == item["ip"]


def test_undo_clears_the_cached_decision_and_logs_it():
    store, dash = make()
    item = dash.review_queue()["items"][0]
    store.put_decision(item["ip"], {"action": "monitor"}, 600)
    assert dash.review(item["request_id"], item["ip"], "undo", None)[0] == 200
    assert store.get_decision(item["ip"]) is None
    assert any(e["type"] == "review_undone" for e in store.events("2026-12-13", 1000))


def test_review_rejects_bad_input_and_unknown_items():
    _, dash = make()
    item = dash.review_queue()["items"][0]
    assert dash.review(item["request_id"], "not-an-ip", "approve", None)[0] == 400
    assert dash.review(item["request_id"], item["ip"], "delete", None)[0] == 400
    assert dash.review("nope", item["ip"], "approve", None)[0] == 404
    dash.review(item["request_id"], item["ip"], "approve", None)
    assert dash.review(item["request_id"], item["ip"], "approve", None)[0] == 404   # already resolved


def test_lookup_returns_cached_decision_and_history():
    _, dash = make()
    status, body = dash.lookup("203.0.113.10")
    assert status == 200 and body["cached_decision"]["action"] == "block"
    assert {e["type"] for e in body["events"]} >= {"decision", "blocked"}


def test_lookup_of_a_stranger_says_so_and_bad_input_is_a_400():
    _, dash = make()
    status, body = dash.lookup("203.0.113.250")
    assert status == 200 and body["cached_decision"] is None and body["events"] == [] and body["note"]
    assert dash.lookup("drop table")[0] == 400 and dash.lookup("")[0] == 400


def test_impact_series_targets_and_scenarios():
    _, dash = make()
    data = dash.impact(14)
    assert len(data["series"]) == 14
    assert data["targets"] == {"harmless_blocked_max": 0.10, "block_coverage_min": 0.70}
    assert data["scenario_pass"] == {"passed": 6, "counted": 7}
    assert any(p["new_pattern_alert"] for p in data["series"])
    assert all(p["unusual_ip_days"] is not None for p in data["series"])


def test_scenario_pass_ignores_skipped_scenarios():
    store, dash = make()
    dash.scenarios = lambda: [{"scenario": 1, "passed": True}, {"scenario": 2, "passed": None}, {"scenario": 3, "passed": False}]
    assert dash.impact(3)["scenario_pass"] == {"passed": 1, "counted": 2}


def test_time_to_block_measures_first_event_to_block():
    store = stores.MemoryStore()
    base = {"event_date": "2026-12-13", "method": "GET", "path": "/"}
    store.log_event({**base, "ts": "2026-12-13T10:00:00.000Z", "request_id": "a", "ip": "1.1.1.1", "type": "decision"})
    store.log_event({**base, "ts": "2026-12-13T10:00:03.000Z", "request_id": "b", "ip": "1.1.1.1", "type": "blocked"})
    store.log_event({**base, "ts": "2026-12-13T10:00:00.000Z", "request_id": "c", "ip": "2.2.2.2", "type": "decision"})
    dash = dashboard_api.Dashboard(store, fake_data.DictReports({}), None, clock=lambda: NOW.timestamp())
    assert dash.time_to_block() == {"sources": 1, "median_s": 3.0, "max_s": 3.0}


def test_route_dispatch_and_unknown_paths():
    _, dash = make()
    assert dash.route("GET", "/api/overview", {}, {})[0] == 200
    assert dash.route("GET", "/api/lookup", {"ip": "203.0.113.10"}, {})[0] == 200
    assert dash.route("GET", "/api/nope", {}, {})[0] == 404
    assert dash.route("POST", "/api/overview", {}, {})[0] == 404


def test_feed_limit_is_clamped():
    _, dash = make()
    assert len(dash.feed(limit=5)["events"]) == 5
    assert len(dash.feed(limit=100000)["events"]) <= 300


def test_fake_data_uses_only_documentation_addresses():
    store, _ = make()
    for event in store.events("2026-12-13", 1000):
        assert event["ip"].startswith(("203.0.113.", "198.51.100.", "192.0.2."))


# ── HTTP server ──────────────────────────────────────────────────────────────
@pytest.fixture()
def server():
    _, dash = make()
    httpd = dashboard_server._Server(("127.0.0.1", 0), dashboard_server.make_handler(dash, "secret-token"))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1], dash
    httpd.shutdown()
    httpd.server_close()


def call(port, method, path, body=None, headers=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers or {})
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    return response.status, response.getheader("Content-Type"), raw


def test_server_serves_the_page_and_api_with_safe_headers(server):
    port, _ = server
    status, ctype, body = call(port, "GET", "/")
    assert status == 200 and ctype.startswith("text/html") and b"SwarmWatch" in body
    status, ctype, body = call(port, "GET", "/api/overview")
    assert status == 200 and json.loads(body)["tiles"]["review_queue"] == 3


def test_server_writes_need_the_token(server):
    port, dash = server
    item = dash.review_queue()["items"][0]
    payload = {"request_id": item["request_id"], "ip": item["ip"], "verdict": "approve"}
    assert call(port, "POST", "/api/review", payload)[0] == 401
    assert call(port, "POST", "/api/review", payload, {"X-Dashboard-Token": "wrong"})[0] == 401
    assert len(dash.review_queue()["items"]) == 3
    assert call(port, "POST", "/api/review", payload, {"X-Dashboard-Token": "secret-token"})[0] == 200
    assert len(dash.review_queue()["items"]) == 2


def test_server_config_reports_that_writes_need_a_token(server):
    port, _ = server
    assert json.loads(call(port, "GET", "/api/config")[2]) == {"write_requires_token": True}


def test_server_rejects_bad_json_and_oversized_bodies(server):
    port, _ = server
    headers = {"X-Dashboard-Token": "secret-token"}
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/api/review", body=b"{not json", headers=headers)
    assert conn.getresponse().status == 400
    conn.close()
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/api/review", body=b"x" * 9000, headers=headers)
    assert conn.getresponse().status == 413
    conn.close()


def test_server_turns_a_broken_source_into_a_502_not_a_crash(server):
    port, dash = server
    dash.store = None
    assert call(port, "GET", "/api/overview")[0] == 502
    assert call(port, "GET", "/api/config")[0] == 200


class _NoSuchKey(Exception):
    pass


def test_s3_reports_reads_the_daily_report_key_and_caches():
    NoSuchKey = _NoSuchKey

    class Client:
        exceptions = type("exceptions", (), {"NoSuchKey": NoSuchKey})
        calls = []

        def get_object(self, Bucket, Key):
            self.calls.append(Key)
            if "2026-12-12" not in Key:
                raise NoSuchKey()
            import io
            return {"Body": io.BytesIO(b'{"event_date": "2026-12-12"}')}

    client = Client()
    reports = dashboard_server.S3Reports("bucket", client=client)
    assert reports.get("2026-12-12") == {"event_date": "2026-12-12"}
    assert reports.get("2026-12-12") == {"event_date": "2026-12-12"}
    assert reports.get("2026-12-11") is None
    assert client.calls == ["monitoring/daily/event_date=2026-12-12/report.json", "monitoring/daily/event_date=2026-12-11/report.json"]


def test_since_hides_earlier_events_without_touching_the_log():
    store, dash = make()
    before = len(store.events("2026-12-13", 1000))
    dash.since = NOW.timestamp() + 1                       # after every event in the fake day
    data = dash.overview()
    assert data["tiles"]["visitors_scored"] == 0 and data["tiles"]["requests_refused"] == 0
    assert data["tiles"]["review_queue"] == 0 and dash.feed()["events"] == []
    assert "since 15:30 UTC" in data["note"] and "not deleted" in data["note"]
    assert len(store.events("2026-12-13", 1000)) == before   # nothing deleted
    assert dash.groups()["event_date"] == "2026-12-13"       # daily reports are unaffected


def test_since_keeps_only_events_logged_after_it():
    store, dash = make()
    events = sorted(store.events("2026-12-13", 1000), key=lambda e: e["ts"])
    middle = dashboard_api._parse_ts(events[len(events) // 2]["ts"]).timestamp()
    dash.since = middle
    kept = dash._events("2026-12-13")
    assert 0 < len(kept) < len(events)
    assert all(dashboard_api._parse_ts(e["ts"]).timestamp() >= middle for e in kept)


def test_parse_since_accepts_now_and_iso_times():
    assert dashboard_server.parse_since("now", now=100.0) == 100.0
    assert dashboard_server.parse_since("2026-12-13T21:00:00Z") == datetime(2026, 12, 13, 21, tzinfo=timezone.utc).timestamp()
    assert dashboard_server.parse_since("2026-12-13T21:00:00") == dashboard_server.parse_since("2026-12-13T21:00:00+00:00")
    with pytest.raises(ValueError):
        dashboard_server.parse_since("tomorrow")


def test_scenario_results_older_than_since_are_ignored_until_the_suite_runs_again(tmp_path):
    path = tmp_path / "results.json"
    path.write_text('[{"scenario": 1, "passed": true}]')
    import os
    os.utime(path, (1000, 1000))
    assert dashboard_server.file_scenarios(str(path), since=2000)() is None
    assert dashboard_server.file_scenarios(str(path), since=500)() == [{"scenario": 1, "passed": True}]
    assert dashboard_server.file_scenarios(str(path))() == [{"scenario": 1, "passed": True}]


def test_review_items_carry_why_the_group_what_it_did_and_what_else_was_seen():
    _, dash = make()
    items = {i["ip"]: i for i in dash.review_queue()["items"]}
    unusual, held = items["203.0.113.200"], items["203.0.113.210"]
    d = unusual["detail"]
    assert "more unusual than 99.8%" in d["why"] and "did not block" in d["why"]
    assert d["summary"].startswith("Sends UDP datagrams") and d["gateway_did"] == "monitor"
    assert d["group_context"]["ip_days"] > 0 and d["group_context"]["usual_response"] == "monitor"
    assert d["has_evidence"] and "Never sent a web request" in d["facts"] and "Protocols: UDP 100%" in d["facts"]
    assert d["activity"]["events_today"] == 2 and d["activity"]["by_type"] == {"decision": 1, "review_queued": 1}
    h = held["detail"]
    assert "wanted to block" in h["why"] and "62%" in h["why"] and h["gateway_did"] == "monitored (not blocked)"
    assert h["activity"]["paths"] == ["/"]


def test_a_review_item_without_logged_behavior_says_so_instead_of_failing():
    store, dash = make()
    store.log_event({"ts": "2026-12-13T15:00:00.000Z", "event_date": "2026-12-13", "request_id": "old1", "ip": "203.0.113.250",
                     "type": "review_queued", "method": "GET", "path": "/mcp",
                     "decision": {"attacker_group": "Old group", "action": "monitor", "notify": "analyst_review", "unusualness": 99.7}})
    item = next(i for i in dash.review_queue()["items"] if i["ip"] == "203.0.113.250")
    assert item["detail"]["has_evidence"] is False and item["detail"]["facts"] == []
    assert item["detail"]["summary"] is None and item["detail"]["group_context"] is None


def test_evidence_facts_are_plain_sentences_and_skip_what_is_zero():
    facts = dashboard_api.evidence_facts({"f_sessions": 1, "f_distinct_dst_ports": 1, "f_share_tcp": 1.0, "f_share_udp": 0.0,
                                          "f_http_sessions": 5, "f_distinct_http_paths": 1, "f_mcp_sessions": 2,
                                          "f_share_mcp_ports": 1.0, "f_active_span_s": 7200, "org": "Example Net"})
    assert facts[0] == "1 connection today, to 1 different port"
    assert "Protocols: TCP 100%" in facts and not any("UDP" in f for f in facts)
    assert "Sent 5 web requests across 1 distinct path" in facts and "2 MCP sessions" in facts
    assert "Aimed at: MCP ports 100%" in facts and "Active over 2.0 h" in facts and facts[-1] == "Network owner: Example Net"
    assert dashboard_api.evidence_facts(None) == [] and dashboard_api.evidence_facts({}) == []


def test_review_detail_passes_the_session_rows_through_and_old_items_have_none():
    store, dash = make()
    items = {i["ip"]: i for i in dash.review_queue()["items"]}
    sessions = items["203.0.113.200"]["detail"]["sessions"]
    assert sessions["total"] == 300 and len(sessions["rows"]) == 25 and sessions["rows"][0]["proto"] == "udp"
    web = items["203.0.113.210"]["detail"]["sessions"]
    assert any(r["requests"] and r["requests"][0]["method"] == "POST" for r in web["rows"])
    store.log_event({"ts": "2026-12-13T15:00:00.000Z", "event_date": "2026-12-13", "request_id": "old2", "ip": "203.0.113.251",
                     "type": "review_queued", "method": "GET", "path": "/mcp", "decision": {"action": "monitor", "notify": "analyst_review"}})
    old = next(i for i in dash.review_queue()["items"] if i["ip"] == "203.0.113.251")
    assert old["detail"]["sessions"] is None
    assert "sessions" not in dash.feed()["events"][0]          # the feed stays small: sessions are only in the queue detail
