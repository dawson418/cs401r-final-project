"""Check the packet parser and flow tracker against GreyNoise's own packet captures of stored sessions.

For sessions already in the curated table, GreyNoise serves the raw capture (`GET /v3/sessions/{id}/frames`).
This script parses each capture with `syn_parser` and counts it with `flow_tracker`, then compares with the
values GreyNoise stored for the same session: TTL, the TCP fingerprint, ports, packet and byte counts, TCP flag
counts, and whether the capture is one session or several. It tests how GreyNoise measures things, which is what
a front end has to copy. It cannot say whether a live host sees the same TTL as the honeypot did.

Inputs are two files in a folder OUTSIDE the repository (captures contain attacker payloads and source IPs; they
are research data owned by GreyNoise and must not be committed or redistributed):
    sessions.json                  stored fields for each session (see docs/07_frontend.md)
    session-<session id>.pcap      the capture for each one

    python src/frontend/pcap_compare.py --dir /some/folder/outside/the/repo

The report holds counts and match rates only.
"""

import argparse
import json
import os
import struct
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import syn_parser  # noqa: E402
from flow_tracker import FlowTracker  # noqa: E402

LINKTYPE_ETHERNET, LINKTYPE_RAW_IP = 1, 101


def read_pcap(path):
    """Classic pcap only. Returns (linktype, [(timestamp, bytes), ...])."""
    data = open(path, "rb").read()
    magic = data[:4]
    endian, scale = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
                     b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}.get(magic, (None, None))
    if endian is None:
        raise ValueError("not a classic pcap file")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    packets, offset = [], 24
    while offset + 16 <= len(data):
        seconds, fraction, captured, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        packets.append((seconds + fraction * scale, data[offset:offset + captured]))
        offset += captured
    return linktype, packets


def parse(linktype, frame):
    if linktype == LINKTYPE_RAW_IP:
        return syn_parser.parse_ip_packet(frame)
    if linktype == LINKTYPE_ETHERNET:
        return syn_parser.parse_ethernet_packet(frame)
    raise ValueError(f"unsupported link type {linktype}")


def compare_session(stored, linktype, packets):
    """Returns {check name: True/False} for one session."""
    parsed = [(ts, parse(linktype, frame)) for ts, frame in packets]
    parsed = [(ts, p) for ts, p in parsed if p is not None]
    visitor = stored["source_ip"]
    inbound = [p for _, p in parsed if p.src_ip == visitor]
    if not inbound:
        return {"visitor_found_in_capture": False}
    local = inbound[0].dst_ip
    tracker = FlowTracker({local})
    for ts, p in parsed:
        tracker.observe(p, ts)
    flows = [f for fs in tracker._by_day.values() for f in fs]
    stored_ttl = json.loads(stored["srcttl"] or "null") or []
    stored_ja4t = json.loads(stored["ja4t"] or "null") or []
    stored_flags = json.loads(stored["tcpflags"] or "null") or {}
    stored_protocol = json.loads(stored["protocol"] or "null") or []
    flow = flows[0] if len(flows) == 1 else None
    n = lambda key: int(float(stored[key])) if stored.get(key) not in (None, "") else None  # noqa: E731
    checks = {
        "visitor_found_in_capture": True,
        "one_flow": len(flows) == 1,
        "packet_count": len(parsed) == n("packets"),
        "inbound_packet_count": len(inbound) == n("src_packets"),
        "bytes_ip_total_length": sum(p.length for _, p in parsed) == n("bytes"),
        "src_bytes_ip_total_length": sum(p.length for p in inbound) == n("src_bytes"),
        "data_bytes_both_directions": sum(p.payload_len for _, p in parsed) == (n("data_bytes") or 0),
        "tracker_data_bytes": flow is not None and flow.data_bytes == (n("data_bytes") or 0),
        "tracker_packets": flow is not None and flow.packets == n("packets"),
        "tracker_bytes": flow is not None and flow.bytes == n("bytes"),
        "visitor_port": inbound[0].src_port == n("source_port"),
        "local_port": inbound[0].dst_port == n("destination_port"),
    }
    if stored_ttl:
        checks["ttl_first_inbound_packet"] = inbound[0].ttl == stored_ttl[0]
        checks["ttl_all_values_set"] = sorted({p.ttl for p in inbound}) == sorted(set(stored_ttl))
    if stored_ja4t and any(p.syn for p in inbound):
        first_syn = next(p.syn for p in inbound if p.syn)
        checks["fingerprint_string"] = first_syn.fingerprint == stored_ja4t[0]
    if stored_flags and "tcp" in stored_protocol:
        for key, ours in (("syn", "syn"), ("syn-ack", "synack"), ("ack", "ack"), ("rst", "rst"), ("fin", "fin"),
                          ("psh", "psh")):
            checks[f"tracker_flag_{key}"] = flow is not None and getattr(flow, ours) == int(stored_flags.get(key) or 0)
    protocols = set(stored_protocol)
    seen = {"tcp" if inbound[0].proto == 6 else "udp" if inbound[0].proto == 17 else "icmp"}
    checks["transport_label"] = seen <= protocols
    return checks


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", required=True, help="folder with sessions.json and the .pcap files (outside the repository)")
    args = ap.parse_args()
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if os.path.abspath(args.dir).startswith(repo):
        sys.exit("--dir must be outside the repository: captures are GreyNoise research data and hold attacker payloads")
    stored = json.load(open(os.path.join(args.dir, "sessions.json")))
    totals, by_group, missing = defaultdict(lambda: [0, 0]), defaultdict(lambda: defaultdict(lambda: [0, 0])), 0
    for row in stored:
        path = os.path.join(args.dir, f"session-{row['session_id']}.pcap")
        if not os.path.exists(path):
            missing += 1
            continue
        linktype, packets = read_pcap(path)
        for name, ok in compare_session(row, linktype, packets).items():
            for bucket in (totals[name], by_group[row["grp"]][name]):
                bucket[0] += bool(ok)
                bucket[1] += 1
    print(json.dumps({"sessions": len(stored), "captures_missing": missing,
                      "match_rate": {k: f"{v[0]}/{v[1]}" for k, v in sorted(totals.items())},
                      "by_group": {g: {k: f"{v[0]}/{v[1]}" for k, v in sorted(c.items()) if v[0] != v[1]}
                                   for g, c in by_group.items()}}, indent=2))


if __name__ == "__main__":
    main()
