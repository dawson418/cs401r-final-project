import pytest

import syn_parser
from packet_fixtures import (LINUX, MSS_ONLY, WINDOWS_LIKE, ACK, SYN, ethernet, ipv4_syn, tcp_options)


def parse(**kwargs):
    return syn_parser.parse_ipv4_packet(ipv4_syn(**kwargs))


def test_linux_style_syn_fingerprint():
    info = parse(window=64240, options=LINUX, ttl=53)
    assert info.fingerprint == "64240_2-4-8-1-3_1460_7"
    assert (info.ttl, info.src_port, info.dst_port) == (53, 40000, 9001)
    assert info.src_ip == "198.51.100.7" and info.dst_ip == "192.0.2.10"


def test_windows_style_fingerprint_keeps_nops_and_order():
    assert parse(window=65535, options=WINDOWS_LIKE).fingerprint == "65535_2-1-3-1-1-4_1460_8"


def test_mss_only_leaves_window_scale_absent():
    assert parse(window=65535, options=MSS_ONLY, ttl=248).fingerprint == "65535_2_1460_00"


def test_no_options_uses_absent_placeholders():
    assert parse(window=1024, options=b"").fingerprint == "1024_00_00_00"


def test_trailing_padding_bytes_are_listed():
    # The honeypot data has values like 2-1-3-1-1-8-4-0-0: end-of-list padding counts one entry per byte.
    options = tcp_options(("mss", 1460), ("nop",), ("wscale", 8), ("nop",), ("nop",), ("ts",), ("sack",), ("eol",), ("eol",))
    assert parse(options=options).fingerprint == "64240_2-1-3-1-1-8-4-0-0_1460_8"


def test_window_scale_of_zero_is_a_number_not_absent():
    # 4 + 3 option bytes are padded to 8, so one end-of-list byte is listed after the scale option.
    assert parse(window=8192, options=tcp_options(("mss", 1460), ("wscale", 0))).fingerprint == "8192_2-3-0_1460_0"


def test_only_a_plain_syn_counts():
    assert parse(flags=SYN | ACK) is None          # the reply, not the first packet
    assert parse(flags=ACK) is None
    assert parse(flags=0x04) is None               # reset


def test_other_traffic_is_ignored():
    assert parse(proto=17) is None                 # UDP
    assert syn_parser.parse_ipv4_packet(b"") is None
    assert syn_parser.parse_ipv4_packet(b"\x60" + b"\x00" * 40) is None   # IPv6
    assert syn_parser.parse_ipv4_packet(ipv4_syn()[:30]) is None          # truncated TCP header
    assert parse(frag=0x0010) is None              # later fragment: no TCP header


def test_malformed_option_stops_the_walk_and_keeps_what_came_before():
    options = tcp_options(("mss", 1460), ("raw", b"\x09\x01"))   # option length 1 is invalid
    info = parse(options=options)
    assert info.option_kinds == (2,) and info.mss == 1460


def test_ethernet_frames_with_and_without_vlan_tag():
    packet = ipv4_syn(options=LINUX)
    assert syn_parser.parse_ethernet_frame(ethernet(packet)).fingerprint == "64240_2-4-8-1-3_1460_7"
    assert syn_parser.parse_ethernet_frame(ethernet(packet, vlan=5)).fingerprint == "64240_2-4-8-1-3_1460_7"
    assert syn_parser.parse_ethernet_frame(ethernet(packet, ethertype=0x86DD)) is None
    assert syn_parser.parse_ethernet_frame(b"\x00" * 10) is None


@pytest.mark.parametrize("value,expected", [
    ("65535_2-1-3-1-1-4_1460_8", (65535, 1460, 8, 6)),
    ("1024_00_00_00", (1024, 0, 0, 1)),            # no options still counts as one entry
    ("65535_2_1460_00", (65535, 1460, 0, 1)),      # MSS only also counts as one
    ("42340_2-4-8-1-3_1460_10", (42340, 1460, 10, 5)),
])
def test_row_builder_reads_parser_output_the_way_the_sql_does(value, expected):
    import row_builder
    assert row_builder.parse_fingerprint(value) == expected
