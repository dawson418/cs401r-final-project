import http.client
import json
import socket
import threading

import capture
import enforcement
import frontend_server
import scoring
import stores
import syn_parser
from flow_tracker import FlowTracker
from packet_fixtures import ACK, LINUX, SYN, ethernet, ipv4_syn

HOST_IP, TOKEN = "192.0.2.10", "test-token"


class SpyScorer:
    """Records every row it is asked to score and answers like the fake scorer."""

    def __init__(self):
        self.rows, self.inner = [], scoring.FakeScorer()

    def score(self, row):
        self.rows.append(row)
        return self.inner.score(row)


def start(org_overrides=None):
    scorer = SpyScorer()
    gateway = enforcement.Gateway(stores.MemoryStore(), scorer, enforcement.Settings(token=TOKEN))
    tracker = FlowTracker({HOST_IP})
    front = frontend_server.FrontEnd(gateway, tracker, frontend_server.OrgResolver(org_overrides))
    server = frontend_server.make_frontend_server(front, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return front, scorer, server


def connect(server):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], source_address=("127.0.0.1", 0), timeout=5)
    conn.connect()
    return conn, conn.sock.getsockname()[1]


def feed_syn(tracker, visitor_port, server, ts=None, ttl=53, window=64240, options=LINUX):
    frame = ethernet(ipv4_syn(src="127.0.0.1", dst=HOST_IP, sport=visitor_port, dport=server.server_address[1],
                              ttl=ttl, window=window, options=options))
    tracker.observe(syn_parser.parse_ethernet_packet(frame), ts)


def post(conn, path="/mcp", body=b'{"jsonrpc":"2.0","method":"initialize","id":1}'):
    conn.request("POST", path, body=body, headers={"content-type": "application/json"})
    response = conn.getresponse()
    response.read()
    return response.status


def test_scored_row_carries_the_measured_values_not_zeros():
    front, scorer, server = start()
    conn, port = connect(server)
    feed_syn(front.tracker, port, server)
    post(conn)
    row = scorer.rows[-1]
    assert row["f_mean_src_ttl"] == 53 and row["f_tcp_window"] == 64240
    assert (row["f_tcp_mss"], row["f_tcp_wscale"], row["f_tcp_options"]) == (1460, 7, 5)
    assert row["f_mcp_sessions"] == 1 and row["f_mcp_initialize"] == 1 and row["f_http_sessions"] == 1
    assert front.tracker.unmatched_http == 0
    server.shutdown()


def test_without_capture_the_gap_is_counted_not_hidden():
    front, scorer, server = start()
    conn, _ = connect(server)
    post(conn)
    assert front.tracker.unmatched_http == 1
    assert scorer.rows[-1]["f_mean_src_ttl"] == 0
    server.shutdown()


def test_organization_name_is_sent_for_the_endpoint_to_map():
    front, scorer, server = start({"127.0.0.0/8": "Example Research Org"})
    conn, port = connect(server)
    feed_syn(front.tracker, port, server)
    post(conn)
    assert scorer.rows[-1]["ctx_org"] == "Example Research Org"
    server.shutdown()


def test_recon_from_a_measured_visitor_is_still_blocked():
    front, scorer, server = start()
    statuses = []
    for _ in range(4):
        conn, port = connect(server)
        feed_syn(front.tracker, port, server)
        statuses.append(post(conn))
    assert 403 in statuses
    server.shutdown()


def test_a_bearer_token_client_is_served_and_never_scored():
    front, scorer, server = start()
    conn, port = connect(server)
    feed_syn(front.tracker, port, server)
    conn.request("POST", "/mcp", body=json.dumps({"jsonrpc": "2.0", "method": "tools/list", "id": 1}),
                 headers={"authorization": f"Bearer {TOKEN}", "content-type": "application/json"})
    response = conn.getresponse()
    response.read()
    assert response.status == 200 and scorer.rows == []
    server.shutdown()


class FakeSocket:
    def __init__(self, frames, stop):
        self.frames, self.stop = list(frames), stop

    def recv(self, size):
        if self.frames:
            return self.frames.pop(0)
        self.stop.set()
        raise socket.timeout()


def test_capture_loop_feeds_the_tracker_and_stops():
    tracker, stop = FlowTracker({HOST_IP}), threading.Event()
    frames = [ethernet(ipv4_syn(src="198.51.100.7", dst=HOST_IP, options=LINUX)),
              ethernet(ipv4_syn(src="198.51.100.7", dst=HOST_IP, sport=40001, options=LINUX)),
              b"\x00" * 5,                                     # junk is skipped
              ethernet(ipv4_syn(src="198.51.100.7", dst="203.0.113.1"))]   # not to this host
    capture.capture_loop(FakeSocket(frames, stop), tracker, stop, expire_every_s=0)
    assert len(tracker.ip_days()) == 1
    (key,) = tracker.ip_days()
    assert len(tracker.records_for(*key)) == 2


def test_packet_capture_refuses_clearly_off_linux(monkeypatch):
    monkeypatch.delattr(socket, "AF_PACKET", raising=False)
    try:
        capture.open_packet_socket()
    except RuntimeError as exc:
        assert "Linux" in str(exc)
    else:
        raise AssertionError("expected RuntimeError")


# ── behind nginx ─────────────────────────────────────────────────────────────
def start_behind_proxy():
    scorer = SpyScorer()
    gateway = enforcement.Gateway(stores.MemoryStore(), scorer, enforcement.Settings(token=TOKEN))
    tracker = FlowTracker({HOST_IP})
    front = frontend_server.FrontEnd(gateway, tracker)
    server = frontend_server.make_frontend_server(front, "127.0.0.1", 0, behind_proxy=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return front, scorer, server


def proxied_post(server, visitor_ip, visitor_port, server_port, headers_extra=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    headers = {"content-type": "application/json", "x-frontend-client-ip": visitor_ip,
               "x-frontend-client-port": str(visitor_port), "x-frontend-server-port": str(server_port),
               **(headers_extra or {})}
    conn.request("POST", "/mcp", body=b'{"jsonrpc":"2.0","method":"initialize","id":1}', headers=headers)
    response = conn.getresponse()
    response.read()
    return response.status


def test_behind_nginx_the_visitor_is_read_from_the_proxy_headers():
    front, scorer, server = start_behind_proxy()
    syn = ethernet(ipv4_syn(src="198.51.100.7", dst=HOST_IP, sport=40123, dport=9001, ttl=53, options=LINUX))
    front.tracker.observe(syn_parser.parse_ethernet_packet(syn))
    proxied_post(server, "198.51.100.7", 40123, 9001)
    row = scorer.rows[-1]
    assert row["source_ip"] == "198.51.100.7" and row["f_mean_src_ttl"] == 53 and row["f_tcp_window"] == 64240
    assert front.tracker.unmatched_http == 0
    server.shutdown()


def test_proxy_headers_are_ignored_when_not_behind_a_proxy():
    front, scorer, server = start()          # direct mode
    proxied_post(server, "198.51.100.7", 40123, 9001)
    assert scorer.rows[-1]["source_ip"] == "127.0.0.1"
    server.shutdown()


def test_proxy_headers_are_never_trusted_from_a_non_loopback_peer():
    headers = {"x-frontend-client-ip": "198.51.100.7", "x-frontend-client-port": "1", "x-frontend-server-port": "9001"}
    assert frontend_server.resolve_client("203.0.113.5", 5555, 9001, headers, True) == ("203.0.113.5", 5555, 9001)
    assert frontend_server.resolve_client("127.0.0.1", 5555, 8080, headers, True) == ("198.51.100.7", 1, 9001)


def test_malformed_proxy_headers_fall_back_to_the_peer():
    headers = {"x-frontend-client-ip": "not an ip", "x-frontend-client-port": "x", "x-frontend-server-port": "y"}
    assert frontend_server.resolve_client("127.0.0.1", 5555, 8080, headers, True) == ("127.0.0.1", 5555, 8080)


def test_the_gateway_never_sees_the_proxy_headers():
    front, scorer, server = start_behind_proxy()
    seen = []
    original = front.gateway.handle
    front.gateway.handle = lambda ip, method, path, headers, body, **kw: (seen.append(dict(headers)), original(ip, method, path, headers, body, **kw))[1]
    proxied_post(server, "198.51.100.7", 40123, 9001)
    assert seen and not any(k.startswith("x-frontend-") for k in seen[0])
    server.shutdown()


# ── demo reset ───────────────────────────────────────────────────────────────
def reset_call(conn, token=TOKEN, body=b"{}"):
    headers = {"content-type": "application/json"}
    if token:
        headers["authorization"] = f"Bearer {token}"
    conn.request("POST", "/__demo/reset", body=body, headers=headers)
    response = conn.getresponse()
    response.read()
    return response.status


def test_reset_needs_the_demo_token():
    front, scorer, server = start()
    conn, _ = connect(server)
    assert reset_call(conn, token=None) == 401
    assert reset_call(conn, token="wrong") == 401
    assert reset_call(conn) == 200
    server.shutdown()


def test_reset_forgets_the_callers_decision_counters_and_captures():
    front, scorer, server = start()
    conn, port = connect(server)
    feed_syn(front.tracker, port, server)
    post(conn)
    day = stores.utc_day(__import__("time").time())
    assert front.tracker.records_for("127.0.0.1", day)
    assert front.gateway.store.get_decision("127.0.0.1") is not None
    assert reset_call(conn) == 200
    assert not front.tracker.records_for("127.0.0.1", day)
    assert front.gateway.store.get_decision("127.0.0.1") is None
    server.shutdown()


def test_reset_can_pin_a_stand_in_organization_for_the_caller_only():
    front, scorer, server = start()
    conn, port = connect(server)
    reset_call(conn, body=b'{"org": "Censys, Inc."}')
    feed_syn(front.tracker, port, server)
    post(conn)
    assert scorer.rows[-1]["ctx_org"] == "Censys, Inc."
    assert front.resolver.lookup("198.51.100.9") is None
    reset_call(conn)                                  # a plain reset removes the pin
    assert front.resolver.lookup("127.0.0.1") is None
    server.shutdown()


def test_reset_is_disabled_without_a_token_configured_and_not_reachable_as_a_gateway_path():
    scorer = SpyScorer()
    gateway = enforcement.Gateway(stores.MemoryStore(), scorer, enforcement.Settings(token=""))
    front = frontend_server.FrontEnd(gateway, FlowTracker({HOST_IP}))
    assert front.handle("203.0.113.9", 1, 9001, "POST", "/__demo/reset", {"authorization": "Bearer "}, b"{}").status == 401


def test_store_clear_ip_leaves_other_visitors_alone():
    store = stores.MemoryStore()
    store.put_decision("a", {"action": "block"}, 100)
    store.put_decision("b", {"action": "block"}, 100)
    store.bump_activity("a", "2026-12-12", {"requests": 1})
    store.clear_ip("a", "2026-12-12")
    assert store.get_decision("a") is None and store.get_decision("b") is not None


def test_tracker_forget_removes_only_that_visitor():
    t = FlowTracker({HOST_IP})
    for ip in ("198.51.100.1", "198.51.100.2"):
        t.observe(syn_parser.parse_ethernet_packet(ethernet(ipv4_syn(src=ip, dst=HOST_IP, sport=4000, dport=9001))), 1_700_000_000)
    assert t.forget("198.51.100.1") == 1
    assert len(t.ip_days()) == 1


# ── keeping the endpoint warm ────────────────────────────────────────────────
class Cold:
    """A scorer that fails its first calls, like a serverless endpoint that has scaled to zero."""

    def __init__(self, failures, error=scoring.ScoreError):
        self.failures, self.error, self.calls = failures, error, []

    def score(self, row):
        self.calls.append(row)
        if len(self.calls) <= self.failures:
            raise self.error("ModelError")
        return {}


def test_warm_up_retries_until_the_endpoint_answers():
    scorer, naps = Cold(2), []
    assert frontend_server.warm_up(scorer, attempts=5, pause_s=7, sleep=naps.append) is True
    assert len(scorer.calls) == 3 and naps == [7, 7]


def test_warm_up_gives_up_after_its_attempts_without_raising():
    scorer = Cold(99, error=scoring.ScoreTimeout)
    assert frontend_server.warm_up(scorer, attempts=3, pause_s=0, sleep=lambda s: None) is False
    assert len(scorer.calls) == 3


def test_the_warming_row_is_inert_and_cannot_be_a_real_visitor():
    import ipaddress
    scorer = Cold(0)
    frontend_server.warm_up(scorer)
    assert scorer.calls[0]["source_ip"] == frontend_server.WARM_ROW["source_ip"]
    assert ipaddress.ip_address(frontend_server.WARM_ROW["source_ip"]) in ipaddress.ip_network("192.0.2.0/24")
