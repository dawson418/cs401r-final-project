"""Read every packet to and from this host and hand it to the flow tracker (Linux only).

A packet socket needs CAP_NET_RAW, not full root. Give the service that one capability and run it as an
ordinary user (docs/07_frontend.md).
"""

import socket
import threading
import time

import syn_parser

ETH_P_ALL = 0x0003


def open_packet_socket(interface=None):
    if not hasattr(socket, "AF_PACKET"):
        raise RuntimeError("packet capture needs Linux (AF_PACKET); run with --no-capture elsewhere")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    if interface:
        sock.bind((interface, 0))
    sock.settimeout(1.0)
    return sock


def capture_loop(sock, tracker, stop, clock=time.time, expire_every_s=5.0, max_frame=65535):
    """Run until `stop` is set. `sock` needs only recv(); idle flows are expired every few seconds."""
    last_expiry = clock()
    while not stop.is_set():
        try:
            frame = sock.recv(max_frame)
        except socket.timeout:
            frame = None
        except OSError:
            break
        now = clock()
        if frame:
            packet = syn_parser.parse_ethernet_packet(frame)
            if packet is not None:
                tracker.observe(packet, now)
        if now - last_expiry >= expire_every_s:
            tracker.expire(now)
            last_expiry = now
