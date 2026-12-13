import random

import knock
import syn_parser

SRC, DST = "10.2.0.5", "203.0.113.10"


def parse(profile, dport=23):
    shape = knock.PROFILES[profile]
    packet = knock.build_syn(SRC, DST, 40000, dport, shape["ttl"], shape["window"], shape["options"])
    return packet, syn_parser.parse_ipv4_packet(packet)


def test_the_hand_built_syn_reads_back_through_our_own_parser():
    packet, syn = parse("botnet")
    assert (syn.src_ip, syn.dst_ip, syn.src_port, syn.dst_port) == (SRC, DST, 40000, 23)
    assert (syn.ttl, syn.window, syn.mss, syn.wscale) == (51, 5840, 1460, 1)
    assert list(syn.option_kinds[:4]) == [2, 8, 3, 4]


def test_profiles_have_their_distinct_shapes():
    assert list(parse("fast_scanner")[1].option_kinds) == [] and parse("fast_scanner")[1].window == 1024
    assert list(parse("rdp")[1].option_kinds) == [2] and parse("rdp")[1].ttl == 117


def test_checksums_are_valid():
    packet, _ = parse("botnet")
    assert knock.checksum(packet[:20]) == 0                                   # IP header sums to zero
    import socket, struct
    tcp = packet[20:]
    pseudo = socket.inet_aton(SRC) + socket.inet_aton(DST) + struct.pack("!BBH", 0, 6, len(tcp))
    assert knock.checksum(pseudo + tcp) == 0


def test_options_are_padded_to_a_multiple_of_four_bytes():
    for shape in knock.PROFILES.values():
        assert len(knock.encode_options(shape["options"])) % 4 == 0


def test_send_knocks_sends_one_syn_per_port_per_repeat_with_varying_source_ports():
    class FakeSocket:
        def __init__(self):
            self.sent = []

        def sendto(self, packet, address):
            self.sent.append((packet, address))

    sock = FakeSocket()
    assert knock.send_knocks(SRC, DST, (23, 2323), repeats=3, rng=random.Random(1), sock=sock) == 6
    assert {a for _, a in sock.sent} == {(DST, 0)}
    ports = [syn_parser.parse_ipv4_packet(p).src_port for p, _ in sock.sent]
    assert len(set(ports)) > 1
