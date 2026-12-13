"""Knock-and-leave traffic for the demo: bare SYN probes that never finish a connection.

The kernel's own TCP stack cannot send a scanner's SYN (its window, options and TTL are fixed), so the SYNs are
built by hand and sent on a raw socket. Needs root. Only aim it at OUR demo host (docs/07_frontend.md), never at
the GreyNoise sensors or anyone else's machines.

The fingerprint profiles below are shapes seen in the honeypot data (the ones the model blocked or allowed when
measured through the live endpoint on December 12). They are stand-ins for a scanner, not captured packets.
"""

import random
import socket
import struct

SYN = 0x02

# Options are (kind, data) pairs; every profile is padded to a multiple of four bytes by the builder.
PROFILES = {
    # Telnet-sweeping botnet: small window, MSS + timestamps + window scale 1 + SACK, trailing end-of-list.
    "botnet": dict(ttl=51, window=5840, options=[(2, struct.pack("!H", 1460)), (8, b"\0" * 8), (3, b"\x01"), (4, b""), (0, b"")]),
    # Fast internet-wide scanner: no options, window 1024, TTL near 250.
    "fast_scanner": dict(ttl=244, window=1024, options=[]),
    # Windows-style RDP prober.
    "rdp": dict(ttl=117, window=8192, options=[(2, struct.pack("!H", 1460))]),
}


def encode_options(options):
    raw = b""
    for kind, data in options:
        raw += bytes([kind]) if kind in (0, 1) else bytes([kind, 2 + len(data)]) + data
    return raw + b"\0" * (-len(raw) % 4)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_syn(src, dst, sport, dport, ttl, window, options, ip_id=0, seq=0):
    """An IPv4 packet carrying one TCP SYN, headers and checksums included."""
    opts = encode_options(options)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, ((20 + len(opts)) // 4) << 4, SYN, window, 0, 0) + opts
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), ip_id, 0x4000, ttl, socket.IPPROTO_TCP, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + tcp


def build_udp(src, dst, sport, dport, ttl, payload=b"", ip_id=0):
    """An IPv4 packet carrying one UDP datagram. The UDP checksum is left at 0, which IPv4 allows."""
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), ip_id, 0x4000, ttl, socket.IPPROTO_UDP, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + udp


# Scenario 6's stimulus: a large flood of big UDP datagrams to random high ports. Measured through the live endpoint on
# December 13, 2026 (see docs/07_frontend.md): a 300-datagram sweep like this is more unusual than about 99.8% of the
# attackers the model learned from and falls in a mild group, so the model does not block it and asks for a human.
UDP_SWEEP = dict(count=300, payload_len=512, ttl=128, port_low=20000, port_high=65000)


def send_udp_sweep(src, dst, count=300, payload_len=512, ttl=128, port_low=20000, port_high=65000, rng=None, sock=None):
    """Send `count` UDP datagrams to random ports from random source ports. Returns the number sent."""
    rng = rng or random.Random()
    own_socket = sock is None
    if own_socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)   # needs root
    sent = 0
    try:
        for _ in range(count):
            packet = build_udp(src, dst, rng.randint(1024, 65000), rng.randint(port_low, port_high), ttl,
                               b"z" * payload_len, ip_id=rng.randint(0, 65535))
            sock.sendto(packet, (dst, 0))
            sent += 1
    finally:
        if own_socket:
            sock.close()
    return sent


def send_knocks(src, dst, ports, profile="botnet", repeats=15, rng=None, sock=None):
    """Send `repeats` SYNs to each port from random source ports. Returns the number sent."""
    rng = rng or random.Random()
    shape = PROFILES[profile]
    own_socket = sock is None
    if own_socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)   # needs root
    sent = 0
    try:
        for _ in range(repeats):
            for port in ports:
                packet = build_syn(src, dst, rng.randint(1024, 65000), port, shape["ttl"], shape["window"],
                                   shape["options"], ip_id=rng.randint(0, 65535), seq=rng.getrandbits(32))
                sock.sendto(packet, (dst, 0))
                sent += 1
    finally:
        if own_socket:
            sock.close()
    return sent
