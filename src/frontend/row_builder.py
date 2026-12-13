"""Build the model's input row for one source IP on one UTC day from that visitor's sessions.

This is a Python copy of the aggregation in `src/features/ip_daily_features_v3.sql`. The honeypot rows
come from that SQL; a live front end that sees real traffic has to produce rows the same way, or the model
is fed numbers it never saw in training. `src/frontend/offline_compare.py` checks this module against the
SQL's output on stored sessions.

A session here is whatever the source calls one: a GreyNoise session in the stored data, one TCP
connection (or one UDP/ICMP flow) on the live front end. The row builder does not care which.

Owner features are not built here. The endpoint derives the four `f_owner_*` inputs itself from the
`ctx_org` string in the row (src/models/swarmwatch_model.py `decide`), so the row only carries `org`.
"""

import re
import statistics
from dataclasses import dataclass
from datetime import datetime

# Mirrors the CASE in the SQL. A missing port falls through to "other", like the SQL's ELSE.
_FAMILIES = (
    ("telnet", (23, 2323)), ("ssh", (22, 2222)), ("rdp", (3389,)), ("sip", (5060, 5061)),
    ("database", (3306, 5432, 1433, 6379, 27017, 9200, 11211)), ("mcp_ports", (9001, 9002, 9009)),
    ("web_or_icmp", (443, 80, 8080, 8000, 8443, 8888, 3000, 0)),
)
WEB_ALT_PORTS = (80, 8080, 8000, 3000, 8443)
MCP_PATH = re.compile(r"^/(api/)?(mcp|sse|messages)", re.IGNORECASE)
BODY_INITIALIZE = re.compile(r'"method"\s*:\s*"initialize"')
BODY_TOOLS_LIST = re.compile(r'"method"\s*:\s*"tools/list"')
BODY_TOOLS_CALL = re.compile(r'"method"\s*:\s*"tools/call"')

# The 29 model inputs a front end measures. The four owner inputs come from `org` (see module docstring).
BASE_MODEL_FEATURES = (
    "f_sessions", "f_active_span_s", "f_distinct_dst_ports", "f_share_port_443", "f_share_web_alt_ports",
    "f_share_telnet", "f_share_ssh", "f_share_rdp", "f_share_sip", "f_share_database", "f_share_mcp_ports",
    "f_share_other_ports", "f_share_syn_only", "f_share_udp", "f_share_icmp", "f_mean_packets", "f_mean_bytes",
    "f_distinct_protocol_sets", "f_distinct_ja4t", "f_mean_src_ttl", "f_tcp_window", "f_tcp_mss", "f_tcp_wscale",
    "f_tcp_options", "f_src_port_spread", "f_share_low_src_port", "f_http_sessions", "f_distinct_http_paths",
    "f_mcp_sessions",
)
# Other columns of the v3 table that the gateway's policy and caching use.
EXTRA_FEATURES = ("f_share_tcp", "f_share_with_data", "f_mcp_initialize", "f_mcp_tools_list", "f_mcp_tools_call")


@dataclass
class SessionRecord:
    """One session's fields, named like the stored honeypot columns they come from."""
    event_time: datetime
    destination_port: "int | None" = None
    source_port: "int | None" = None
    src_ttl: "int | None" = None
    ja4t: tuple = ()                 # fingerprints seen in the session; the first one gives the parts
    packets: int = 0
    bytes: int = 0
    data_bytes: int = 0
    protocols: "tuple | None" = ()   # None when the source gave no protocol list
    tcp_syn: int = 0                 # SYN / ACK flag counts for the session
    tcp_ack: int = 0
    http_paths: tuple = ()
    http_bodies: tuple = ()


def keeps_body(text):
    """True if a request body matters to the MCP features (the same test the offline comparison's SQL uses)."""
    return "jsonrpc" in text or any(r.search(text) for r in (BODY_INITIALIZE, BODY_TOOLS_LIST, BODY_TOOLS_CALL))


def port_family(port):
    for name, ports in _FAMILIES:
        if port in ports:
            return name
    return "other"


def parse_fingerprint(ja4t):
    """Split `window_options_mss_wscale` the way the SQL does. Returns (window, mss, wscale, option_count).

    Parts that are not whole numbers come back as None (the SQL's TRY_CAST). `00` is the number 0. The option
    count is the number of dash-separated entries, so both "no options" (`00`) and "MSS only" (`2`) count 1.
    """
    if ja4t is None:
        return None, None, None, None
    parts = ja4t.split("_")
    parts += [""] * (4 - len(parts))
    return _int_or_none(parts[0]), _int_or_none(parts[2]), _int_or_none(parts[3]), len(parts[1].split("-"))


def _int_or_none(text):
    try:
        return int(text)
    except ValueError:
        return None


def _median(values):
    """Upper median. The SQL's approx_percentile(x, 0.5) returns an element of the data, and on an even
    count it picks the upper of the two middle values (checked against stored rows, offline_compare.py)."""
    return statistics.median_high(values) if values else 0


def _share(records, test):
    return sum(1 for r in records if test(r)) / len(records)


def _has(protocols, name):
    return protocols is not None and name in protocols


def _is_syn_only(r):
    return _has(r.protocols, "tcp") and r.tcp_syn > 0 and r.tcp_ack == 0 and r.data_bytes == 0


def _is_mcp(r):
    return any(MCP_PATH.search(p) for p in r.http_paths) or any("jsonrpc" in b for b in r.http_bodies)


def build_row(records, org=None, source_ip=None, event_date=None):
    """The model's input row for one IP-day. `records` must be non-empty."""
    if not records:
        raise ValueError("a row needs at least one session")
    n = len(records)
    times = [r.event_time for r in records]
    fingerprints = [parse_fingerprint(r.ja4t[0] if r.ja4t else None) for r in records]
    ttls = [r.src_ttl for r in records if r.src_ttl is not None]
    src_ports = [r.source_port for r in records if r.source_port is not None]
    families = [port_family(r.destination_port) for r in records]
    protocol_sets = {"+".join(sorted(r.protocols)) for r in records if r.protocols is not None}
    http_paths = {p for r in records for p in r.http_paths}
    row = {
        "f_sessions": n,
        "f_active_span_s": int((max(times) - min(times)).total_seconds()),
        "f_distinct_dst_ports": len({r.destination_port for r in records if r.destination_port is not None}),
        "f_share_port_443": _share(records, lambda r: r.destination_port == 443),
        "f_share_web_alt_ports": _share(records, lambda r: r.destination_port in WEB_ALT_PORTS),
        "f_mean_src_ttl": sum(ttls) / len(ttls) if ttls else 0,
        "f_tcp_window": _median([f[0] for f in fingerprints if f[0] is not None]),
        "f_tcp_mss": _median([f[1] for f in fingerprints if f[1] is not None]),
        "f_tcp_wscale": _median([f[2] for f in fingerprints if f[2] is not None]),
        "f_tcp_options": _median([f[3] for f in fingerprints if f[3] is not None]),
        "f_src_port_spread": statistics.stdev(src_ports) if len(src_ports) > 1 else 0.0,
        "f_share_low_src_port": _share(records, lambda r: r.source_port is not None and r.source_port < 32768),
        "f_share_syn_only": _share(records, _is_syn_only),
        "f_share_tcp": _share(records, lambda r: _has(r.protocols, "tcp")),
        "f_share_udp": _share(records, lambda r: _has(r.protocols, "udp")),
        "f_share_icmp": _share(records, lambda r: _has(r.protocols, "icmp")),
        "f_share_with_data": _share(records, lambda r: r.data_bytes > 0),
        "f_distinct_protocol_sets": len(protocol_sets),
        "f_mean_packets": sum(r.packets for r in records) / n,
        "f_mean_bytes": sum(r.bytes for r in records) / n,
        "f_http_sessions": sum(1 for r in records if _has(r.protocols, "http")),
        "f_distinct_http_paths": len(http_paths),
        "f_distinct_ja4t": len({f for r in records for f in r.ja4t}),
        "f_mcp_sessions": sum(1 for r in records if _is_mcp(r)),
        "f_mcp_initialize": sum(1 for r in records if any(BODY_INITIALIZE.search(b) for b in r.http_bodies)),
        "f_mcp_tools_list": sum(1 for r in records if any(BODY_TOOLS_LIST.search(b) for b in r.http_bodies)),
        "f_mcp_tools_call": sum(1 for r in records if any(BODY_TOOLS_CALL.search(b) for b in r.http_bodies)),
    }
    for column, family in (("f_share_telnet", "telnet"), ("f_share_ssh", "ssh"), ("f_share_rdp", "rdp"),
                           ("f_share_sip", "sip"), ("f_share_database", "database"),
                           ("f_share_mcp_ports", "mcp_ports"), ("f_share_other_ports", "other")):
        row[column] = sum(1 for f in families if f == family) / n
    if source_ip is not None:
        row["source_ip"] = source_ip
    if event_date is not None:
        row["event_date"] = event_date
    if org:
        row["ctx_org"] = org
    return row
