"""Hand-built packets for the front-end tests. Nothing here is captured traffic."""

import socket
import struct

SYN, ACK = 0x02, 0x10


def tcp_options(*items):
    """items: ("mss", 1460), ("nop",), ("wscale", 7), ("sack",), ("ts",), ("eol",), ("raw", bytes)."""
    out = b""
    for item in items:
        kind = item[0]
        if kind == "mss":
            out += b"\x02\x04" + struct.pack("!H", item[1])
        elif kind == "nop":
            out += b"\x01"
        elif kind == "wscale":
            out += b"\x03\x03" + bytes([item[1]])
        elif kind == "sack":
            out += b"\x04\x02"
        elif kind == "ts":
            out += b"\x08\x0a" + b"\x00" * 8
        elif kind == "eol":
            out += b"\x00"
        elif kind == "raw":
            out += item[1]
    return out


def ipv4_syn(src="198.51.100.7", dst="192.0.2.10", sport=40000, dport=9001, ttl=53, window=64240,
             options=b"", flags=SYN, proto=6, frag=0, payload=b""):
    padded = options + b"\x00" * (-len(options) % 4)   # a sender pads the options block to 4 bytes
    offset = (20 + len(padded)) // 4
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1000, 0, offset << 4, flags, window, 0, 0) + padded + payload
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0x1234, frag, ttl, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ip + tcp


def ethernet(packet, ethertype=0x0800, vlan=None):
    header = b"\x02" * 6 + b"\x04" * 6
    if vlan is not None:
        header += struct.pack("!HH", 0x8100, vlan)
    return header + struct.pack("!H", ethertype) + packet


LINUX = tcp_options(("mss", 1460), ("sack",), ("ts",), ("nop",), ("wscale", 7))      # 2-4-8-1-3
WINDOWS_LIKE = tcp_options(("mss", 1460), ("nop",), ("wscale", 8), ("nop",), ("nop",), ("sack",))  # 2-1-3-1-1-4
MSS_ONLY = tcp_options(("mss", 1460))                                                # 2


def ipv4_udp(src="198.51.100.7", dst="192.0.2.10", sport=5000, dport=5060, ttl=53, payload=b""):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, ttl, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip + udp


def ipv4_icmp(src="198.51.100.7", dst="192.0.2.10", ttl=53, payload=b""):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 1, 0, ttl, 1, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip + icmp
