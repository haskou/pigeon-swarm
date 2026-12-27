# SPDX-License-Identifier: AGPL-3.0-only
"""Packets for the firewall rule of a QUIC listener, sent over the loopback device.

quic_packets.py flood <first byte, hex> <sources> <packets> <packets a second>
    UDP packets that start with the byte, in turn from <sources> addresses of
    127.0.0.0/8 (at most 60000); a rate of 0 is as fast as it goes.
quic_packets.py fragments <packets>
    Initials whose first fragment is the bare UDP header, to a receiver of its own;
    prints how many arrived. It needs a namespace where nothing listens on the port.
quic_packets.py fragments-unheard <packets>
    The same packets with no receiver, for a namespace where a node listens.

A packet is an Initial by its first byte only: the rule reads no more than that.
"""

import socket
import struct
import sys
import time

TARGET = ("127.0.0.1", 4001)
PAYLOAD_BYTES = 1200
UDP_HEADER_BYTES = 8
MORE_FRAGMENTS = 0x2000


def flood(first_byte, sources, packets, per_second):
    payload = bytes([first_byte]) + bytes(PAYLOAD_BYTES - 1)
    senders = []
    for number in range(sources):
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.bind((f"127.1.{number // 250}.{number % 250 + 1}", 0))
        senders.append(sender)
    start = time.monotonic()
    for number in range(packets):
        if per_second:
            early = start + number / per_second - time.monotonic()
            if early > 0:
                time.sleep(early)
        senders[number % sources].sendto(payload, TARGET)
    print(f"sent={packets} seconds={time.monotonic() - start:.2f}")


def ipv4_packet(identifier, offset, more, data):
    flags = (MORE_FRAGMENTS if more else 0) | (offset // 8)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), identifier, flags, 64, socket.IPPROTO_UDP, 0,
        socket.inet_aton("127.0.0.2"), socket.inet_aton(TARGET[0]),
    )
    return header + data


def send_in_two_fragments(raw, identifier):
    payload = bytes([0xC3]) + bytes(PAYLOAD_BYTES - 1)
    datagram = struct.pack("!HHHH", 5555, TARGET[1], UDP_HEADER_BYTES + len(payload), 0) + payload
    for offset, more, data in (
        (0, True, datagram[:UDP_HEADER_BYTES]),
        (UDP_HEADER_BYTES, False, datagram[UDP_HEADER_BYTES:]),
    ):
        raw.sendto(ipv4_packet(identifier, offset, more, data), (TARGET[0], 0))


def raw_sender():
    return socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)


def fragments_unheard(packets):
    raw = raw_sender()
    for identifier in range(1, packets + 1):
        send_in_two_fragments(raw, identifier)


def fragments(packets):
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(TARGET)
    receiver.settimeout(0.5)
    raw = raw_sender()
    arrived = 0
    for identifier in range(1, packets + 1):
        send_in_two_fragments(raw, identifier)
        # One at a time, so a full receive buffer never looks like a drop. After the
        # first miss the rest go out without the wait.
        try:
            receiver.recv(65535)
            arrived += 1
        except (TimeoutError, BlockingIOError):
            receiver.settimeout(0)
    print(f"arrived={arrived}")


def main(arguments):
    match arguments:
        case ["flood", first_byte, sources, packets, per_second]:
            flood(int(first_byte, 16), int(sources), int(packets), int(per_second))
        case ["fragments", packets]:
            fragments(int(packets))
        case ["fragments-unheard", packets]:
            fragments_unheard(int(packets))
        case _:
            sys.exit(__doc__)


main(sys.argv[1:])
