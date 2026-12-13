"""Read the first packet (the SYN) of a TCP connection and turn it into the model's fingerprint values.

The model's network inputs (docs/SPLIT.md section 6, `src/features/ip_daily_features_v3.sql`) come from this
packet: the IP time-to-live, and four TCP header values (window size, option kinds in order, maximum segment
size, window scale). The honeypot data writes them as one string, `window_options_mss_wscale`, with `00`
standing in for an absent part, for example `65535_2-1-3-1-1-4_1460_8` or `1024_00_00_00`.

This module computes those values from plain header fields with the standard library only. It does not use
anyone's fingerprinting code. The string format was read off the stored honeypot values (see
docs/07_frontend.md), not taken from a specification.
"""

import socket
import struct
from dataclasses import dataclass

TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10
_ABSENT = "00"


@dataclass(frozen=True)
class SynInfo:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    ttl: int
    window: int
    option_kinds: tuple
    mss: "int | None"
    wscale: "int | None"

    @property
    def fingerprint(self):
        """`window_options_mss_wscale`, the same layout the honeypot data uses."""
        options = "-".join(str(k) for k in self.option_kinds) or _ABSENT
        mss = _ABSENT if self.mss is None else str(self.mss)
        wscale = _ABSENT if self.wscale is None else str(self.wscale)
        return f"{self.window}_{options}_{mss}_{wscale}"


def parse_tcp_options(raw):
    """Walk the TCP options block. Returns (kinds, mss, wscale).

    Every option byte sequence is listed in the order it appears. End-of-list (0) padding bytes are listed
    too, one entry each, which matches stored values such as `2-1-3-1-1-8-4-0-0`. A malformed option stops
    the walk; what was read before it is kept.
    """
    kinds, mss, wscale, i = [], None, None, 0
    while i < len(raw):
        kind = raw[i]
        if kind in (0, 1):
            kinds.append(kind)
            i += 1
            continue
        if i + 1 >= len(raw):
            break
        length = raw[i + 1]
        if length < 2 or i + length > len(raw):
            break
        kinds.append(kind)
        if kind == 2 and length == 4:
            mss = struct.unpack("!H", raw[i + 2:i + 4])[0]
        elif kind == 3 and length == 3:
            wscale = raw[i + 2]
        i += length
    return tuple(kinds), mss, wscale


@dataclass(frozen=True)
class Packet:
    """The parts of an IPv4 packet the flow tracker counts. `syn` is set only for a plain TCP SYN."""
    proto: int            # 6 TCP, 17 UDP, 1 ICMP
    src_ip: str
    dst_ip: str
    src_port: int         # 0 for ICMP
    dst_port: int
    ttl: int
    length: int           # IP total length, headers included
    tcp_flags: int        # 0 for UDP and ICMP
    payload_len: int      # bytes after the TCP/UDP/ICMP header
    syn: "SynInfo | None" = None


def parse_ip_packet(packet):
    """Parse a raw IPv4 packet (TCP, UDP or ICMP). Anything else, or a malformed packet, returns None."""
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    proto = packet[9]
    if ihl < 20 or len(packet) < ihl or proto not in (1, 6, 17):
        return None
    if struct.unpack("!H", packet[6:8])[0] & 0x1FFF:  # not the first fragment: no transport header here
        return None
    total = min(struct.unpack("!H", packet[2:4])[0], len(packet)) or len(packet)
    ttl = packet[8]
    src_ip, dst_ip = socket.inet_ntoa(packet[12:16]), socket.inet_ntoa(packet[16:20])
    body = packet[ihl:total]
    if proto == 1:
        return Packet(1, src_ip, dst_ip, 0, 0, ttl, total, 0, len(body))   # the whole ICMP message counts as data
    if proto == 17:
        if len(body) < 8:
            return None
        src_port, dst_port = struct.unpack("!HH", body[0:4])
        return Packet(17, src_ip, dst_ip, src_port, dst_port, ttl, total, 0, max(len(body) - 8, 0))
    if len(body) < 20:
        return None
    src_port, dst_port = struct.unpack("!HH", body[0:4])
    data_offset = (body[12] >> 4) * 4
    flags = body[13]
    if data_offset < 20 or len(body) < data_offset:
        return None
    syn = None
    if flags & TCP_SYN and not flags & TCP_ACK:
        window = struct.unpack("!H", body[14:16])[0]
        kinds, mss, wscale = parse_tcp_options(body[20:data_offset])
        syn = SynInfo(src_ip, dst_ip, src_port, dst_port, ttl, window, kinds, mss, wscale)
    return Packet(6, src_ip, dst_ip, src_port, dst_port, ttl, total, flags, len(body) - data_offset, syn)


def parse_ipv4_packet(packet):
    """Parse a raw IPv4 packet. Returns a SynInfo for a plain SYN (SYN set, ACK clear), otherwise None."""
    parsed = parse_ip_packet(packet)
    return parsed.syn if parsed else None


def parse_ethernet_packet(frame):
    """Like parse_ip_packet, for an Ethernet frame (what a Linux packet socket delivers). One VLAN tag is skipped."""
    if len(frame) < 14:
        return None
    ethertype, offset = struct.unpack("!H", frame[12:14])[0], 14
    if ethertype == 0x8100 and len(frame) >= 18:
        ethertype, offset = struct.unpack("!H", frame[16:18])[0], 18
    if ethertype != 0x0800:
        return None
    return parse_ip_packet(frame[offset:])


def parse_ethernet_frame(frame):
    """A SynInfo for a plain SYN inside an Ethernet frame, otherwise None."""
    parsed = parse_ethernet_packet(frame)
    return parsed.syn if parsed else None
