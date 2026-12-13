import syn_parser
from flow_tracker import FlowTracker, utc_day
from packet_fixtures import ACK, LINUX, SYN, ipv4_icmp, ipv4_syn, ipv4_udp

HOST, VISITOR = "192.0.2.10", "198.51.100.7"
RST, PSH, FIN = 0x04, 0x08, 0x01
T = 1_786_000_000.0   # an arbitrary instant in December 2026


def seen(tracker, packet, ts):
    return tracker.observe(syn_parser.parse_ip_packet(packet), ts)


def inbound(tracker, ts, flags=SYN, **kw):
    kw.setdefault("options", LINUX if flags == SYN else b"")
    return seen(tracker, ipv4_syn(src=VISITOR, dst=HOST, flags=flags, **kw), ts)


def outbound(tracker, ts, flags, sport=9001, dport=40000):
    return seen(tracker, ipv4_syn(src=HOST, dst=VISITOR, sport=sport, dport=dport, flags=flags, ttl=64), ts)


def new():
    return FlowTracker({HOST})


def test_bare_port_scan_is_a_syn_and_a_reset():
    t = new()
    inbound(t, T)
    outbound(t, T + 0.01, RST | ACK)
    (record,) = t.records_for(VISITOR, utc_day(T))
    assert (record.packets, record.tcp_syn, record.tcp_ack, record.data_bytes) == (2, 1, 0, 0)
    assert record.src_ttl == 53 and record.ja4t == ("64240_2-4-8-1-3_1460_7",)
    assert record.protocols == ("tcp",) and (record.destination_port, record.source_port) == (9001, 40000)
    row = t.row_for(VISITOR, utc_day(T))
    assert row["f_share_syn_only"] == 1.0 and row["f_mean_packets"] == 2 and row["f_mean_src_ttl"] == 53


def test_syn_retransmit_stays_in_the_same_flow():
    t = new()
    inbound(t, T)
    inbound(t, T + 1)
    outbound(t, T + 1.1, RST | ACK)
    (record,) = t.records_for(VISITOR, utc_day(T))
    assert (record.packets, record.tcp_syn) == (3, 2)


def test_a_syn_after_a_reset_is_the_same_session_until_the_connection_goes_quiet():
    # In GreyNoise's captures: SYN, RST-ACK, then the scanner's retransmitted SYN seconds later, one session.
    t = new()
    inbound(t, T)
    outbound(t, T + 0.01, RST | ACK)
    inbound(t, T + 4)
    (record,) = t.records_for(VISITOR, utc_day(T))
    assert (record.packets, record.tcp_syn) == (3, 2)
    inbound(t, T + 4 + 61)           # quiet for longer than the idle timeout: a new session
    assert len(t.records_for(VISITOR, utc_day(T))) == 2


def test_flags_are_counted_like_the_stored_sessions():
    t = new()
    inbound(t, T)
    outbound(t, T + 0.01, SYN | ACK)
    inbound(t, T + 0.02, ACK)
    inbound(t, T + 0.03, PSH | ACK, payload=b"x")
    inbound(t, T + 0.04, FIN | ACK)
    (flow,) = (f for fs in t._by_day.values() for f in fs)
    assert (flow.syn, flow.synack, flow.ack, flow.psh, flow.fin, flow.rst) == (1, 1, 1, 1, 1, 0)


def test_completed_connection_with_a_request_is_not_syn_only():
    t = new()
    inbound(t, T)
    outbound(t, T + 0.01, SYN | ACK)
    inbound(t, T + 0.02, ACK)
    inbound(t, T + 0.03, PSH | ACK, payload=b"GET /mcp HTTP/1.1\r\n\r\n")
    assert t.attach_http(VISITOR, 40000, 9001, "/mcp", b'{"jsonrpc":"2.0","method":"initialize"}', now=T + 0.03)
    row = t.row_for(VISITOR, utc_day(T))
    assert row["f_share_syn_only"] == 0.0 and row["f_http_sessions"] == 1 and row["f_mcp_sessions"] == 1
    assert row["f_mcp_initialize"] == 1 and row["f_share_with_data"] == 1.0
    assert row["f_distinct_protocol_sets"] == 1 and row["f_mean_packets"] == 4
    assert t.tcp_coverage(VISITOR, utc_day(T)) == 1.0


def test_packets_in_the_middle_of_an_unseen_connection_are_ignored():
    t = new()
    assert inbound(t, T, ACK) is None
    assert t.records_for(VISITOR, utc_day(T)) == []


def test_traffic_not_involving_this_host_is_ignored():
    t = new()
    assert seen(t, ipv4_syn(src=VISITOR, dst="203.0.113.99", options=LINUX), T) is None


def test_udp_and_icmp_flows():
    t = new()
    seen(t, ipv4_udp(src=VISITOR, dst=HOST, dport=5060, payload=b"OPTIONS"), T)
    seen(t, ipv4_icmp(src=VISITOR, dst=HOST), T + 1)
    udp, icmp = sorted(t.records_for(VISITOR, utc_day(T)), key=lambda r: r.protocols)[::-1]
    assert icmp.protocols == ("icmp",) and (icmp.destination_port, icmp.source_port) == (0, 0)
    assert udp.protocols == ("udp",) and udp.ja4t == () and udp.src_ttl == 53
    row = t.row_for(VISITOR, utc_day(T))
    assert row["f_share_udp"] == 0.5 and row["f_share_icmp"] == 0.5 and row["f_tcp_window"] == 0


def test_http_request_with_no_captured_connection_is_visible_not_silent():
    t = new()
    assert t.attach_http(VISITOR, 40001, 9001, "/mcp", b"", now=T) is False
    assert t.unmatched_http == 1
    assert t.tcp_coverage(VISITOR, utc_day(T)) == 0.0
    row = t.row_for(VISITOR, utc_day(T))
    assert row["f_mean_src_ttl"] == 0 and row["f_http_sessions"] == 1   # the false-zero case, now flagged


def test_idle_flows_are_forgotten_and_the_next_packet_starts_a_new_session():
    t = new()
    inbound(t, T)
    assert t.expire(T + 120) == 1
    inbound(t, T + 121)
    assert len(t.records_for(VISITOR, utc_day(T))) == 2


def test_sessions_group_by_utc_day():
    t = new()
    inbound(t, T)
    inbound(t, T + 86400, sport=40001)
    assert len(t.ip_days()) == 2


def test_unrelated_request_bodies_are_not_stored():
    t = new()
    inbound(t, T)
    t.attach_http(VISITOR, 40000, 9001, "/", b"hello", now=T)
    (record,) = t.records_for(VISITOR, utc_day(T))
    assert record.http_bodies == () and record.http_paths == ("/",)


# ── answers to this host's own requests are not visitors ─────────────────────
HOST = "192.0.2.10"


def udp(tracker, ts, src, dst, sport, dport):
    return tracker.observe(syn_parser.parse_ip_packet(ipv4_udp(src=src, dst=dst, sport=sport, dport=dport)), ts)


def test_a_dns_style_answer_to_a_query_this_host_sent_is_not_a_visitor():
    t = FlowTracker({HOST})
    udp(t, T, HOST, "203.0.113.53", 41000, 53)             # we ask
    assert udp(t, T + 0.02, "203.0.113.53", HOST, 53, 41000) is None   # the answer
    assert t.ip_days() == []


def test_unsolicited_udp_still_starts_a_visitor_flow():
    t = FlowTracker({HOST})
    assert udp(t, T, "198.51.100.7", HOST, 5000, 5060) is not None
    assert len(t.ip_days()) == 1


def test_an_answer_after_the_idle_timeout_is_treated_as_unsolicited():
    t = FlowTracker({HOST})
    udp(t, T, HOST, "203.0.113.53", 41000, 53)
    assert udp(t, T + 31, "203.0.113.53", HOST, 53, 41000) is not None


def test_the_rest_of_a_forgotten_connection_does_not_come_back_as_a_visitor():
    t = FlowTracker({HOST})
    inbound(t, T, sport=40555)
    t.forget(VISITOR)
    outbound(t, T + 0.01, SYN | ACK, dport=40555)
    inbound(t, T + 0.02, ACK, sport=40555)
    assert t.ip_days() == []


def test_session_rows_are_plain_rows_newest_first_with_the_http_request_details():
    t = new()
    inbound(t, T, sport=40001, dport=9001)
    t.attach_http(VISITOR, 40001, 9001, "/mcp", b'{"jsonrpc": "2.0", "method": "initialize"}\n\x00', now=T + 0.1, method="POST",
                  user_agent="curl/8.4.0", content_type="application/json")
    inbound(t, T + 5, sport=40002, dport=23)
    out = t.session_rows(VISITOR, utc_day(T))
    assert out["total"] == 2 and [r["dst_port"] for r in out["rows"]] == [23, 9001]      # newest first
    scan, web = out["rows"]
    assert scan["proto"] == "tcp" and scan["ttl"] == 53 and scan["flags"] == "SYN 1" and scan["requests"] == []
    assert scan["ja4t"] and web["ja4t"] == scan["ja4t"]
    request = web["requests"][0]
    assert (request["method"], request["path"], request["ua"], request["type"]) == ("POST", "/mcp", "curl/8.4.0", "application/json")
    assert request["bytes"] == 44 and request["body"].startswith('{"jsonrpc": "2.0", "method": "initialize"}')
    assert "\\x0a" in request["body"] and "\\x00" in request["body"]                  # control characters are written out
    assert t.session_rows(VISITOR, utc_day(T), limit=1)["rows"][0]["dst_port"] == 23 and t.session_rows(VISITOR, utc_day(T), limit=1)["total"] == 2
    assert t.session_rows("203.0.113.99", utc_day(T)) == {"total": 0, "rows": []}


def test_only_method_path_user_agent_type_size_and_a_short_body_preview_are_kept_never_other_headers():
    t = new()
    inbound(t, T, sport=40003, dport=9001)
    t.attach_http(VISITOR, 40003, 9001, "/mcp", b"x" * 5000, now=T + 0.1, method="POST", user_agent="u" * 500, content_type="text/plain")
    request = t.session_rows(VISITOR, utc_day(T))["rows"][0]["requests"][0]
    assert set(request) == {"method", "path", "ua", "type", "bytes", "body"}
    assert len(request["body"]) == 200 and len(request["ua"]) == 160 and request["bytes"] == 5000
