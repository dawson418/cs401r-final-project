import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import row_builder as rb

T0 = datetime(2026, 12, 11, 10, 0, 0)
ROOT = Path(__file__).resolve().parent.parent


def rec(i=0, **kwargs):
    base = dict(event_time=T0 + timedelta(seconds=i), destination_port=9001, source_port=40000 + i, src_ttl=53,
                ja4t=("64240_2-4-8-1-3_1460_7",), packets=2, bytes=120, data_bytes=0, protocols=("tcp",),
                tcp_syn=1, tcp_ack=0)
    base.update(kwargs)
    return rb.SessionRecord(**base)


def test_feature_list_matches_the_models_inputs():
    """If Hayden changes the model's inputs, this fails and the builder must follow."""
    text = (ROOT / "src/models/swarmwatch_model.py").read_text()
    block = text[text.index("MODEL_FEATURES = ["):]
    block = block[:block.index("]")]
    model_inputs = re.findall(r'"(f_[a-z0-9_]+)"', block)
    owner = {f for f in model_inputs if f.startswith("f_owner_")}
    assert len(model_inputs) == 33 and len(owner) == 4
    assert sorted(f for f in model_inputs if f not in owner) == sorted(rb.BASE_MODEL_FEATURES)


def test_builder_returns_every_input_it_promises():
    row = rb.build_row([rec(0), rec(1)])
    for name in rb.BASE_MODEL_FEATURES + rb.EXTRA_FEATURES:
        assert name in row, name


def test_single_syn_probe_looks_like_a_port_scan():
    row = rb.build_row([rec()])
    assert row["f_sessions"] == 1 and row["f_active_span_s"] == 0
    assert row["f_share_syn_only"] == 1.0 and row["f_share_tcp"] == 1.0 and row["f_share_udp"] == 0.0
    assert row["f_share_mcp_ports"] == 1.0 and row["f_distinct_dst_ports"] == 1
    assert row["f_mean_src_ttl"] == 53
    assert (row["f_tcp_window"], row["f_tcp_mss"], row["f_tcp_wscale"], row["f_tcp_options"]) == (64240, 1460, 7, 5)
    assert row["f_src_port_spread"] == 0.0           # one connection: no spread, like the SQL's COALESCE
    assert row["f_distinct_ja4t"] == 1


def test_no_options_and_mss_only_both_count_one_option():
    assert rb.build_row([rec(ja4t=("1024_00_00_00",))])["f_tcp_options"] == 1
    assert rb.build_row([rec(ja4t=("65535_2_1460_00",))])["f_tcp_options"] == 1


def test_non_tcp_sessions_have_zero_fingerprint_values():
    row = rb.build_row([rec(ja4t=(), src_ttl=None, protocols=("icmp",), destination_port=0, source_port=0)])
    assert row["f_share_icmp"] == 1.0 and row["f_share_tcp"] == 0.0 and row["f_share_syn_only"] == 0.0
    assert (row["f_tcp_window"], row["f_mean_src_ttl"], row["f_tcp_options"], row["f_distinct_ja4t"]) == (0, 0, 0, 0)
    assert row["f_share_port_443"] == 0.0            # port 0 is the "web or icmp" family but not 443
    assert row["f_share_low_src_port"] == 1.0


def test_port_shares_and_families():
    ports = [23, 22, 3389, 5060, 3306, 9002, 443, 80, 12345, None]
    row = rb.build_row([rec(i, destination_port=p) for i, p in enumerate(ports)])
    assert row["f_share_telnet"] == row["f_share_ssh"] == row["f_share_rdp"] == 0.1
    assert row["f_share_sip"] == row["f_share_database"] == row["f_share_mcp_ports"] == 0.1
    assert row["f_share_other_ports"] == 0.2         # port 12345 and the missing port
    assert row["f_share_port_443"] == 0.1 and row["f_share_web_alt_ports"] == 0.1
    assert row["f_distinct_dst_ports"] == 9          # the missing port is not counted


def test_span_ttl_and_port_spread():
    row = rb.build_row([rec(0, src_ttl=50, source_port=1000), rec(90, src_ttl=60, source_port=61000)])
    assert row["f_active_span_s"] == 90 and row["f_mean_src_ttl"] == 55
    assert row["f_src_port_spread"] == pytest.approx(42426.4065, rel=1e-6)    # sample standard deviation
    assert row["f_share_low_src_port"] == 0.5


def test_medians_pick_an_observed_value():
    sessions = [rec(i, ja4t=(f"{w}_2_1460_00",)) for i, w in enumerate((1024, 65535, 65535))]
    assert rb.build_row(sessions)["f_tcp_window"] == 65535


def test_http_and_mcp_detection():
    web = rec(0, protocols=("tcp", "http"), data_bytes=200, http_paths=("/", "/x"), tcp_ack=1)
    mcp_path = rec(1, protocols=("tcp", "http"), http_paths=("/MCP",))
    mcp_body = rec(2, protocols=("tcp", "http"), http_paths=("/other",),
                   http_bodies=('{"jsonrpc":"2.0","method" : "initialize"}',))
    listing = rec(3, protocols=("tcp", "http"), http_bodies=('{"jsonrpc":"2.0","method":"tools/list"}',))
    row = rb.build_row([web, mcp_path, mcp_body, listing])
    assert row["f_http_sessions"] == 4 and row["f_distinct_http_paths"] == 4
    assert row["f_mcp_sessions"] == 3                # /MCP (case-insensitive), a jsonrpc body twice
    assert row["f_mcp_initialize"] == 1 and row["f_mcp_tools_list"] == 1 and row["f_mcp_tools_call"] == 0
    assert row["f_share_syn_only"] == 0.75           # all but the first session: no ACK, no data


def test_syn_only_needs_no_ack_no_data_and_tcp():
    assert rb.build_row([rec(tcp_syn=1, tcp_ack=0)])["f_share_syn_only"] == 1.0
    assert rb.build_row([rec(tcp_syn=1, tcp_ack=1)])["f_share_syn_only"] == 0.0
    assert rb.build_row([rec(data_bytes=10)])["f_share_syn_only"] == 0.0
    assert rb.build_row([rec(protocols=("udp",))])["f_share_syn_only"] == 0.0
    assert rb.build_row([rec(protocols=None)])["f_share_syn_only"] == 0.0


def test_protocol_sets_ignore_order_and_missing_lists():
    sessions = [rec(0, protocols=("tcp", "http")), rec(1, protocols=("http", "tcp")), rec(2, protocols=("udp",)),
                rec(3, protocols=None)]
    assert rb.build_row(sessions)["f_distinct_protocol_sets"] == 2


def test_distinct_fingerprints_counts_every_value_in_every_session():
    sessions = [rec(0, ja4t=("a_2_1_00", "b_2_1_00")), rec(1, ja4t=("a_2_1_00",))]
    assert rb.build_row(sessions)["f_distinct_ja4t"] == 2


def test_identifiers_and_org_are_passed_through():
    row = rb.build_row([rec()], org="Example Telecom", source_ip="203.0.113.5", event_date="2026-12-11")
    assert (row["ctx_org"], row["source_ip"], row["event_date"]) == ("Example Telecom", "203.0.113.5", "2026-12-11")
    assert "ctx_org" not in rb.build_row([rec()])


def test_empty_input_is_refused():
    with pytest.raises(ValueError):
        rb.build_row([])
