"""Turn observed packets into sessions, and join HTTP requests to the connection they arrived on.

One flow is what the honeypot data calls a session: a single connection attempt or exchange between one
visitor and this host. A bare port scan is a SYN and the reply (2 packets). The flow counts every packet in
both directions, the way the stored sessions do (`network.packets`), and counts TCP flags per packet by
kind: a plain SYN, a SYN-ACK, a plain ACK, a RST, a FIN, a PSH. Checked against the stored sessions:
a bare scan is `syn=1, rst=1, packets=2`, and "SYN only" means the visitor never sent a plain ACK or data.

Checked against 30 of GreyNoise's own packet captures (docs/07_frontend.md): packet counts, `bytes` (the sum of
IP total lengths), `data_bytes` (payload both ways; for ICMP the whole message), TTL, ports, the fingerprint
string and the flag counts all match.

Still assumptions:
  * where one session ends and the next starts: here only an idle timeout (60 s for TCP). The captures show
    gaps of 16 s inside a session and that a reset does not end one, but the real timeout is not known;
  * application-protocol labels beyond tcp/udp/icmp/http (here: none for UDP).

Memory is bounded: each IP-day keeps at most MAX_FLOWS_PER_IP_DAY flows, and at most MAX_IP_DAYS IP-days are
kept (the least recently active are dropped first).
"""

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone

import row_builder
from syn_parser import TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN

TCP_PSH = 0x08
TCP, UDP, ICMP = 6, 17, 1
IDLE_TIMEOUT_S = {TCP: 60.0, UDP: 30.0, ICMP: 5.0}
MAX_FLOWS_PER_IP_DAY = 20000
MAX_IP_DAYS = 50000
BODY_KEEP_CHARS = 4000
PREVIEW_CHARS = 200            # request-body preview kept for a person reading a review item
MAX_REQUESTS_PER_FLOW = 20
PROTO_NAMES = {TCP: "tcp", UDP: "udp", ICMP: "icmp"}


def printable_preview(text, limit=None):
    """The first characters of a request body with control and non-printing characters written out as \\xNN."""
    limit = PREVIEW_CHARS if limit is None else limit
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text[:limit])


def utc_day(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


@dataclass
class Flow:
    proto: int
    visitor_ip: str
    visitor_port: int
    local_port: int
    first_seen: float
    last_seen: float
    ttl: "int | None" = None
    fingerprint: "str | None" = None
    packets: int = 0
    bytes: int = 0
    data_bytes: int = 0
    syn: int = 0
    synack: int = 0
    ack: int = 0
    rst: int = 0
    fin: int = 0
    psh: int = 0
    http: bool = False
    http_paths: list = field(default_factory=list)
    http_bodies: list = field(default_factory=list)
    http_requests: list = field(default_factory=list)   # method, path, user agent, type, size, body preview

    def to_record(self):
        protocols = {TCP: ("tcp",), UDP: ("udp",), ICMP: ("icmp",)}[self.proto]
        if self.http:
            protocols = tuple(sorted(protocols + ("http",)))
        stamp = datetime.fromtimestamp(self.first_seen, tz=timezone.utc).replace(tzinfo=None)
        return row_builder.SessionRecord(
            event_time=stamp, destination_port=self.local_port, source_port=self.visitor_port, src_ttl=self.ttl,
            ja4t=(self.fingerprint,) if self.fingerprint else (), packets=self.packets, bytes=self.bytes,
            data_bytes=self.data_bytes, protocols=protocols, tcp_syn=self.syn, tcp_ack=self.ack,
            http_paths=tuple(self.http_paths), http_bodies=tuple(self.http_bodies))


class FlowTracker:
    def __init__(self, local_ips, idle_timeout_s=None):
        self.local_ips = set(local_ips)
        self.idle = {**IDLE_TIMEOUT_S, **(idle_timeout_s or {})}
        self._lock = threading.Lock()
        self._active = {}                  # (visitor_ip, visitor_port, local_port, proto) -> Flow
        self._by_day = OrderedDict()       # (visitor_ip, day) -> [Flow], least recently active first
        self._outbound = {}                # UDP/ICMP exchanges this host started: key -> last time it sent
        self.unmatched_http = 0            # HTTP requests that arrived with no captured connection

    # ── packets ─────────────────────────────────────────────────────────────
    def observe(self, packet, ts=None):
        """Count one parsed packet (syn_parser.Packet). Packets that are not to or from this host are ignored."""
        ts = time.time() if ts is None else ts
        if packet.dst_ip in self.local_ips and packet.src_ip not in self.local_ips:
            inbound, visitor_ip, visitor_port, local_port = True, packet.src_ip, packet.src_port, packet.dst_port
        elif packet.src_ip in self.local_ips and packet.dst_ip not in self.local_ips:
            inbound, visitor_ip, visitor_port, local_port = False, packet.dst_ip, packet.dst_port, packet.src_port
        else:
            return None
        with self._lock:
            flow = self._flow_for(packet, ts, inbound, visitor_ip, visitor_port, local_port)
            if flow is None:
                return None
            self._count(flow, packet, ts, inbound)
            return flow

    def _flow_for(self, packet, ts, inbound, visitor_ip, visitor_port, local_port):
        key = (visitor_ip, visitor_port, local_port, packet.proto)
        flow = self._active.get(key)
        starts = inbound and (packet.syn is not None if packet.proto == TCP else True)
        # A session continues until the connection has been quiet for the idle timeout. A reset does not end it:
        # in GreyNoise's captures a SYN, a RST-ACK and a retransmitted SYN seconds later are one session.
        if flow is not None and ts - flow.last_seen > self.idle[packet.proto]:
            flow = None
        if flow is None and packet.proto != TCP:
            # DNS, NTP and the like: this host asked first, so the answer is not a visitor.
            if not inbound:
                self._outbound[key] = ts
                if len(self._outbound) > 20000:
                    cutoff = ts - max(self.idle.values())
                    self._outbound = {k: t for k, t in self._outbound.items() if t >= cutoff}
                return None
            sent = self._outbound.get(key)
            if sent is not None and ts - sent <= self.idle[packet.proto]:
                self._outbound[key] = ts
                return None
        if flow is None:
            if not starts:
                return None  # the middle of a connection we never saw begin
            flow = Flow(packet.proto, visitor_ip, visitor_port, local_port, ts, ts)
            self._active[key] = flow
            self._remember(flow)
        return flow

    def _remember(self, flow):
        day_key = (flow.visitor_ip, utc_day(flow.first_seen))
        flows = self._by_day.setdefault(day_key, [])
        self._by_day.move_to_end(day_key)
        if len(flows) < MAX_FLOWS_PER_IP_DAY:
            flows.append(flow)
        while len(self._by_day) > MAX_IP_DAYS:
            self._by_day.popitem(last=False)

    @staticmethod
    def _count(flow, packet, ts, inbound):
        flow.last_seen = ts
        flow.packets += 1
        flow.bytes += packet.length
        flow.data_bytes += packet.payload_len
        if inbound and flow.ttl is None:
            flow.ttl = packet.ttl
        if packet.syn is not None and flow.fingerprint is None:
            flow.fingerprint = packet.syn.fingerprint
        if packet.proto != TCP:
            return
        # Counted the way the stored sessions are (checked against GreyNoise's own captures,
        # src/frontend/pcap_compare.py): SYN and SYN-ACK are separate, RST, FIN and PSH count any packet
        # carrying the bit, and ACK counts only packets whose sole flag is ACK.
        flags = packet.tcp_flags
        if flags & TCP_SYN and flags & TCP_ACK:
            flow.synack += 1
        elif flags & TCP_SYN:
            flow.syn += 1
        if flags & TCP_RST:
            flow.rst += 1
        if flags & TCP_FIN:
            flow.fin += 1
        if flags & TCP_PSH:
            flow.psh += 1
        if flags & 0x3F == TCP_ACK:
            flow.ack += 1

    # ── HTTP requests ───────────────────────────────────────────────────────
    def attach_http(self, visitor_ip, visitor_port, local_port, path, body=b"", now=None, method=None, user_agent=None,
                    content_type=None):
        """Record an HTTP request on the connection it arrived on. Returns True if that connection was captured.

        A request with no captured connection (the capture is not running, or it missed the SYN) still counts
        as a session, but with no TTL and no fingerprint: the same gap as before the capture existed. That
        is counted in `unmatched_http` and visible through `tcp_coverage`, so it is never silent.
        """
        now = time.time() if now is None else now
        text = body.decode("utf-8", errors="replace") if isinstance(body, (bytes, bytearray)) else (body or "")
        with self._lock:
            flow = self._active.get((visitor_ip, visitor_port, local_port, TCP))
            matched = flow is not None
            if flow is None:
                self.unmatched_http += 1
                flow = Flow(TCP, visitor_ip, visitor_port, local_port, now, now)
                self._active[(visitor_ip, visitor_port, local_port, TCP)] = flow
                self._remember(flow)
            flow.http = True
            flow.last_seen = max(flow.last_seen, now)
            flow.http_paths.append(path)
            if text and row_builder.keeps_body(text):
                flow.http_bodies.append(text[:BODY_KEEP_CHARS])
            if len(flow.http_requests) < MAX_REQUESTS_PER_FLOW:
                # Only these fields are kept: never the Authorization header, cookies or any other header.
                flow.http_requests.append({"method": method, "path": path, "ua": (user_agent or "")[:160] or None,
                                           "type": (content_type or "")[:60] or None, "bytes": len(body or b""),
                                           "body": printable_preview(text) if text else None})
            return matched

    # ── reading ─────────────────────────────────────────────────────────────
    def forget(self, ip):
        """Drop everything captured for one visitor (demo reset). Returns the number of IP-days removed."""
        with self._lock:
            keys = [k for k in self._by_day if k[0] == ip]
            for key in keys:
                del self._by_day[key]
            for key in [k for k in self._active if k[0] == ip]:
                del self._active[key]          # the rest of that connection (its reply, FIN) is then ignored
            return len(keys)

    def records_for(self, ip, day):
        with self._lock:
            return [f.to_record() for f in self._by_day.get((ip, day), ())]

    def session_rows(self, ip, day, limit=25):
        """The newest sessions for one source and day as plain rows (what a researcher reads in a session export):
        time, protocol, ports, TTL, TCP fingerprint, packet and byte counts, flags, and any HTTP requests."""
        with self._lock:
            flows = list(self._by_day.get((ip, day), ()))
        flows.sort(key=lambda f: f.first_seen, reverse=True)
        rows = []
        for f in flows[:limit]:
            flags = " ".join(f"{name} {n}" for name, n in (("SYN", f.syn), ("SYN-ACK", f.synack), ("ACK", f.ack), ("RST", f.rst),
                                                          ("FIN", f.fin), ("PSH", f.psh)) if n)
            rows.append({"ts": datetime.fromtimestamp(f.first_seen, tz=timezone.utc).strftime("%H:%M:%S"),
                         "proto": PROTO_NAMES.get(f.proto, str(f.proto)), "src_port": f.visitor_port, "dst_port": f.local_port,
                         "ttl": f.ttl, "ja4t": f.fingerprint, "packets": f.packets, "bytes": f.bytes, "data_bytes": f.data_bytes,
                         "flags": flags or None, "requests": [dict(r) for r in f.http_requests]})
        return {"total": len(flows), "rows": rows}

    def row_for(self, ip, day, org=None):
        records = self.records_for(ip, day)
        if not records:
            return None
        return row_builder.build_row(records, org=org, source_ip=ip, event_date=day)

    def tcp_coverage(self, ip, day):
        """Share of this IP-day's TCP flows whose first packet was captured (1.0 = every value is measured)."""
        with self._lock:
            tcp = [f for f in self._by_day.get((ip, day), ()) if f.proto == TCP]
        return sum(1 for f in tcp if f.fingerprint) / len(tcp) if tcp else 1.0

    def expire(self, now=None):
        """Forget idle flows so a later packet starts a new session. Counted flows stay in their IP-day."""
        now = time.time() if now is None else now
        with self._lock:
            idle = [k for k, f in self._active.items() if now - f.last_seen > self.idle[f.proto]]
            for k in idle:
                del self._active[k]
        return len(idle)

    def ip_days(self):
        """(ip, day) pairs seen, least recently active first."""
        with self._lock:
            return list(self._by_day.keys())
