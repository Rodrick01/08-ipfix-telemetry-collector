#!/usr/bin/env python3
"""Send one IPFIX message to a collector, to check that it is alive.

The message defines template 256 (source and destination IPv4 address, protocol and byte
count) and carries two records that use it: 1500 bytes of TCP and 120 bytes of UDP.

    python3 scripts/send_ipfix.py [host] [port]
"""

import socket
import struct
import sys
import time


def message() -> bytes:
    template = struct.pack(
        "!HH HH HH HH HH HH",
        2, 24,      # template set, 24 bytes
        256, 4,     # template 256, four fields
        8, 4,       # sourceIPv4Address
        12, 4,      # destinationIPv4Address
        4, 1,       # protocolIdentifier
        1, 4,       # octetDeltaCount in four octets
    )
    records = b"".join(
        socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BI", protocol, octets)
        for src, dst, protocol, octets in (
            ("10.0.0.1", "10.0.0.2", 6, 1500),
            ("10.0.0.3", "10.0.0.4", 17, 120),
        )
    )
    data = struct.pack("!HH", 256, 4 + len(records)) + records

    body = template + data
    header = struct.pack(
        "!HHIII",
        10,              # version
        16 + len(body),  # message length
        int(time.time()),
        0,               # sequence number
        1,               # observation domain
    )
    return header + body


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 4739

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(message(), (host, port))
    print(f"sent one IPFIX message with two flow records to {host}:{port}")


if __name__ == "__main__":
    main()
