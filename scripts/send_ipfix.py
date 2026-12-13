#!/usr/bin/env python3
"""Send one IPFIX message to a collector, to check that it is alive.

The message defines template 256 (addresses, ports, protocol, byte and packet counts,
start and end times) and carries two records that use it:

    10.0.0.1:51000 -> 10.0.0.2:443  TCP  1500 bytes in 3 packets
    10.0.0.3:53124 -> 10.0.0.4:53   UDP   120 bytes in 2 packets

    python3 scripts/send_ipfix.py [host] [port] [--sampling N]

With --sampling N the message first announces, in an options record, that the exporter
counted one packet in N. The two records stay the same: the collector has to report
them as sampled and multiply them by N in its estimate.
"""

import argparse
import socket
import struct
import time

FLOWS = (
    # source, source port, destination, destination port, protocol, bytes, packets, seconds it lasted
    ("10.0.0.1", 51000, "10.0.0.2", 443, 6, 1500, 3, 2),
    ("10.0.0.3", 53124, "10.0.0.4", 53, 17, 120, 2, 1),
)


def template_set() -> bytes:
    fields = (
        (8, 4),    # sourceIPv4Address
        (12, 4),   # destinationIPv4Address
        (7, 2),    # sourceTransportPort
        (11, 2),   # destinationTransportPort
        (4, 1),    # protocolIdentifier
        (1, 4),    # octetDeltaCount in four octets
        (2, 4),    # packetDeltaCount in four octets
        (152, 8),  # flowStartMilliseconds
        (153, 8),  # flowEndMilliseconds
    )
    record = struct.pack("!HH", 256, len(fields)) + b"".join(struct.pack("!HH", *field) for field in fields)
    return struct.pack("!HH", 2, 4 + len(record)) + record


def data_set(now: float) -> bytes:
    records = b""
    for source, source_port, destination, destination_port, protocol, octets, packets, lasted in FLOWS:
        end = int((now - 1) * 1000)
        start = end - lasted * 1000
        records += socket.inet_aton(source) + socket.inet_aton(destination)
        records += struct.pack("!HHBIIQQ", source_port, destination_port, protocol, octets, packets, start, end)
    return struct.pack("!HH", 256, 4 + len(records)) + records


def sampling_sets(rate: int, domain: int) -> bytes:
    """Announce systematic count-based sampling: one packet taken, rate - 1 skipped."""
    template = struct.pack(
        "!HH HHH HH HH HH",
        3, 22,     # options template set, 22 bytes
        257, 3, 1, # template 257, three fields, the first one is the scope
        149, 4,    # observationDomainId
        305, 4,    # samplingPacketInterval
        306, 4,    # samplingPacketSpace
    )
    record = struct.pack("!III", domain, 1, rate - 1)
    return template + struct.pack("!HH", 257, 4 + len(record)) + record


def message(sampling: int = 0) -> bytes:
    now = time.time()
    domain = 1

    body = template_set()
    if sampling:
        body += sampling_sets(sampling, domain)
    body += data_set(now)

    header = struct.pack(
        "!HHIII",
        10,              # version
        16 + len(body),  # message length
        int(now),        # export time
        0,               # sequence number
        domain,          # observation domain
    )
    return header + body


def main() -> None:
    parser = argparse.ArgumentParser(description="Send one IPFIX message with two flow records to a collector.")
    parser.add_argument("host", nargs="?", default="127.0.0.1")
    parser.add_argument("port", nargs="?", type=int, default=4739)
    parser.add_argument("--sampling", type=int, default=0, metavar="N",
                        help="announce that the exporter counted one packet in N")
    args = parser.parse_args()
    if args.sampling < 0:
        parser.error("--sampling must be 1 or more")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(message(args.sampling), (args.host, args.port))

    sent = f"sent one IPFIX message with two flow records to {args.host}:{args.port}"
    if args.sampling:
        sent += f", announcing that one packet in {args.sampling} was sampled"
    print(sent)


if __name__ == "__main__":
    main()
