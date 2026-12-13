#!/usr/bin/env python3
"""Run softflowd against the collector and check what the collector decoded.

softflowd (https://github.com/irino/softflowd) watches the loopback interface and
exports IPFIX to a collector started by this script. The script then sends traffic it
can count, between documentation addresses it adds to the loopback interface, and
compares three accounts of it: what was sent, what softflowd says it exported, and what
the collector decoded.

    python3 scripts/softflowd_test.py --collector ./ipfix-collector [--sampling 10]

With --sampling N softflowd counts one packet in N and announces it in an options
record. The collector has to learn the rate from there and scale its estimate back to
the traffic that was sent.

Linux only. It needs softflowd, softflowctl, tcpdump and ip, and runs them through sudo
unless it is root already. It uses only the standard library.
"""

import argparse
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime

# Addresses of the traffic. softflowd only looks at packets between them.
SRC4, DST4 = "192.0.2.1", "192.0.2.2"
SRC6, DST6 = "2001:db8::1", "2001:db8::2"
CAPTURE_FILTER = f"(tcp or udp) and ((host {SRC4} and host {DST4}) or (host {SRC6} and host {DST6}))"

# The traffic that is counted: UDP flows that differ in their source port.
UDP_PORT = 9000
FLOWS4, FIRST_PORT4 = 100, 20000
FLOWS6, FIRST_PORT6 = 20, 21000
PACKETS_PER_FLOW = 20
PAYLOAD = 100
BYTES4 = PAYLOAD + 8 + 20  # payload, UDP header, IPv4 header
BYTES6 = PAYLOAD + 8 + 40  # payload, UDP header, IPv6 header

# One TCP connection, sent only when softflowd counts every packet.
TCP_PORT = 9001
TCP_PAYLOAD = 50000

# softflowd reads packets from the kernel in blocks and sees a block only when it is
# full. Packets of one more flow, sent after the counted traffic, push the last block
# through. Their count is not checked.
FLUSH_PORT = 19999
FLUSH_PACKETS = 8000

# softflowd is told to report this interface index, so the test can look for it.
INTERFACE_INDEX = 7

SUDO = [] if hasattr(os, "geteuid") and os.geteuid() == 0 else ["sudo", "-n"]


def run(command, check=True):
    """Run a command and return what it printed."""
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if check and done.returncode != 0:
        raise RuntimeError(f"{' '.join(command)} failed with status {done.returncode}:\n{done.stdout}")
    return done.stdout


def group(title, text):
    """Print text folded under a title in the GitHub Actions log."""
    print(f"::group::{title}")
    print(text.rstrip() if text.strip() else "(empty)")
    print("::endgroup::", flush=True)


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError as error:
        return f"cannot read {path}: {error}"


def scrape(url):
    """Return the samples of /metrics as a dict from 'name{labels}' to value."""
    with urllib.request.urlopen(url, timeout=5) as response:
        text = response.read().decode()
    samples = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            series, _, value = line.rpartition(" ")
            samples[series] = float(value)
    return samples


def wait_for(what, condition, timeout=20.0, pause=0.2):
    """Poll condition until it returns something true."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            value = condition()
        except OSError:
            value = None
        if value:
            return value
        if time.monotonic() > deadline:
            raise RuntimeError(f"timed out waiting for {what}")
        time.sleep(pause)


def statistics(control_socket):
    """Ask softflowd for its counters."""
    text = run(SUDO + ["softflowctl", "-c", control_socket, "statistics"])
    counters = {"text": text, "processed": 0, "non_sampled": 0}
    for line in text.splitlines():
        words = line.replace("(", " ").replace(")", " ").split()
        if line.startswith("Packets processed:"):
            counters["processed"] = int(words[2])
        elif line.startswith("Packets non-sampled:"):
            counters["non_sampled"] = int(words[2])
        elif line.startswith("Flows exported:"):
            # Flows exported: 12 (14 records) in 2 packets (0 failures)
            counters["records"] = int(words[3])
            counters["datagrams"] = int(words[6])
            counters["failures"] = int(words[8])
        elif line.startswith("Packets dropped by libpcap:"):
            counters["dropped"] = int(words[4])
    return counters


def send_udp(family, source, destination, count, receiver):
    """Send count datagrams of PAYLOAD bytes and take each one off the receiving socket."""
    with socket.socket(family, socket.SOCK_DGRAM) as sender:
        sender.bind(source)
        for _ in range(count):
            sender.sendto(bytes(PAYLOAD), destination)
            receiver.recv(PAYLOAD)


def send_tcp():
    """Open one TCP connection, send TCP_PAYLOAD bytes over it and close it."""
    with socket.create_server((DST4, TCP_PORT)) as server:
        with socket.create_connection((DST4, TCP_PORT), source_address=(SRC4, 0)) as client:
            source_port = client.getsockname()[1]
            accepted, _ = server.accept()
            with accepted:
                client.sendall(bytes(TCP_PAYLOAD))
                client.shutdown(socket.SHUT_WR)
                received = 0
                while chunk := accepted.recv(65536):
                    received += len(chunk)
    if received != TCP_PAYLOAD:
        raise RuntimeError(f"the TCP connection carried {received} bytes, not {TCP_PAYLOAD}")
    return source_port


def send_traffic(with_tcp):
    """Send the traffic and return the source port of the TCP connection, if any."""
    receivers = []
    for family, address in ((socket.AF_INET, DST4), (socket.AF_INET6, DST6)):
        receiver = socket.socket(family, socket.SOCK_DGRAM)
        receiver.bind((address, UDP_PORT))
        receiver.settimeout(5)
        receivers.append(receiver)
    receiver4, receiver6 = receivers

    try:
        tcp_source_port = send_tcp() if with_tcp else None
        for flow in range(FLOWS4):
            send_udp(socket.AF_INET, (SRC4, FIRST_PORT4 + flow), (DST4, UDP_PORT), PACKETS_PER_FLOW, receiver4)
        for flow in range(FLOWS6):
            send_udp(socket.AF_INET6, (SRC6, FIRST_PORT6 + flow), (DST6, UDP_PORT), PACKETS_PER_FLOW, receiver6)
        send_udp(socket.AF_INET, (SRC4, FLUSH_PORT), (DST4, UDP_PORT), FLUSH_PACKETS, receiver4)
    finally:
        for receiver in receivers:
            receiver.close()
    return tcp_source_port


def export_datagrams(path):
    """Return the UDP payloads in a pcap file written by tcpdump on an Ethernet-like link."""
    with open(path, "rb") as handle:
        data = handle.read()
    if len(data) < 24:
        return []
    order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    link_header = {1: 14, 113: 16, 276: 20}.get(struct.unpack(order + "I", data[20:24])[0])
    if link_header is None:
        return []

    payloads = []
    offset = 24
    while offset + 16 <= len(data):
        captured = struct.unpack(order + "I", data[offset + 8:offset + 12])[0]
        packet = data[offset + 16 + link_header:offset + 16 + captured]
        offset += 16 + captured
        if len(packet) >= 28 and packet[0] >> 4 == 4:
            payloads.append(packet[(packet[0] & 0x0F) * 4 + 8:])
    return payloads


class Checks:
    """Collects what was checked, so every failure is reported and not only the first."""

    def __init__(self):
        self.failures = []
        self.passed = 0

    def equal(self, what, got, want):
        if got == want:
            self.passed += 1
        else:
            self.failures.append(f"{what}: got {got!r}, want {want!r}")

    def true(self, what, condition):
        if condition:
            self.passed += 1
        else:
            self.failures.append(what)


def check(checks, sampling, exporter, metrics, flows, tcp_source_port, started, finished):
    """Compare what was sent, what softflowd exported and what the collector decoded."""

    def metric(name, **labels):
        text = ",".join(f'{key}="{value}"' for key, value in labels.items())
        return metrics.get(f"{name}{{{text}}}" if text else name)

    # softflowd's own account, and the collector's account of softflowd.
    checks.equal("softflowd export failures", exporter.get("failures"), 0)
    checks.equal("packets dropped by libpcap", exporter.get("dropped"), 0)
    checks.equal("messages rejected", metric("ipfix_parse_errors_total"), 0)
    checks.equal("datagrams received", metric("ipfix_udp_packets_received_total"), exporter.get("datagrams"))
    checks.equal("messages from softflowd", metric("ipfix_messages_total", exporter="127.0.0.1"), exporter.get("datagrams"))
    checks.equal("messages from unknown senders", metric("ipfix_messages_total", exporter="unknown"), None)
    checks.equal("data sets dropped", metric("ipfix_data_sets_dropped_total", exporter="127.0.0.1"), 0)
    checks.equal("flow records decoded", metric("ipfix_flow_records_total", exporter="127.0.0.1"), exporter.get("records"))
    checks.equal("flow lines written", len(flows), exporter.get("records"))
    checks.equal("records lost", metric("ipfix_records_lost_total", exporter="127.0.0.1"), 0)
    checks.equal("sequence resets", metric("ipfix_sequence_resets_total", exporter="127.0.0.1"), 0)
    checks.true("templates and options records were received",
                (metric("ipfix_templates_received_total", exporter="127.0.0.1") or 0) >= 5
                and (metric("ipfix_options_records_total", exporter="127.0.0.1") or 0) >= 1)

    # Every flow says how it was sampled, and where and when softflowd saw it.
    checks.equal("sampling rates on the flows", sorted({flow["sampling_rate"] for flow in flows}), [sampling])
    checks.equal("sampling rate of the exporter", metric("ipfix_sampling_rate", exporter="127.0.0.1"), sampling)
    checks.equal("flow records without a sampling rate",
                 metric("ipfix_flow_records_without_sampling_rate_total", exporter="127.0.0.1"), 0)
    checks.equal("exporters on the flows", sorted({flow["exporter"] for flow in flows}), ["127.0.0.1"])
    checks.equal("interfaces on the flows",
                 sorted({(flow["in_interface"], flow["out_interface"]) for flow in flows}),
                 [(INTERFACE_INDEX, INTERFACE_INDEX)])
    untimed = [flow for flow in flows
               if not started <= seconds(flow.get("start")) <= seconds(flow.get("end")) <= finished]
    checks.equal("flows that did not start and end while the traffic was sent", untimed[:3], [])

    # The UDP flows, one by one. softflowd counts the first packet of every N, and each
    # flow is a whole number of N packets, so the counts are exact.
    by_key = {(flow.get("src_addr"), flow["src_port"], flow.get("dst_addr"), flow["dst_port"], flow["protocol"]): flow
              for flow in flows}
    checks.equal("flows with the same addresses, ports and protocol", len(flows) - len(by_key), 0)
    sampled_packets = PACKETS_PER_FLOW // sampling
    wrong = []
    for source, destination, first_port, count, size in ((SRC4, DST4, FIRST_PORT4, FLOWS4, BYTES4),
                                                         (SRC6, DST6, FIRST_PORT6, FLOWS6, BYTES6)):
        for port in range(first_port, first_port + count):
            flow = by_key.pop((source, port, destination, UDP_PORT, 17), None)
            if flow is None or (flow["packets"], flow["bytes"]) != (sampled_packets, sampled_packets * size):
                wrong.append(flow or f"no flow from {source} port {port}")
    checks.equal(f"UDP flows that do not report {sampled_packets} packets", wrong[:3], [])
    checks.equal("number of those", len(wrong), 0)

    flush = by_key.pop((SRC4, FLUSH_PORT, DST4, UDP_PORT, 17), None)
    checks.true(f"the flush flow reports between 1 and {FLUSH_PACKETS // sampling} packets: {flush}",
                flush is not None and 1 <= flush["packets"] <= FLUSH_PACKETS // sampling)

    if tcp_source_port is not None:
        sent = by_key.pop((SRC4, tcp_source_port, DST4, TCP_PORT, 6), None)
        back = by_key.pop((DST4, TCP_PORT, SRC4, tcp_source_port, 6), None)
        # Each packet adds an IPv4 and a TCP header to the payload: 40 to 100 bytes.
        checks.true(f"the TCP flow reports {TCP_PAYLOAD} bytes of payload plus headers: {sent}",
                    sent is not None and sent["packets"] >= 3
                    and TCP_PAYLOAD + 40 * sent["packets"] <= sent["bytes"] <= TCP_PAYLOAD + 100 * sent["packets"])
        checks.true(f"the TCP flow has a return flow of bare acknowledgements: {back}",
                    back is not None and back["packets"] >= 2
                    and 40 * back["packets"] <= back["bytes"] <= 100 * back["packets"])
    checks.equal("flows nobody sent", list(by_key.values())[:3], [])

    # The counters add up to the flows, and the estimate is the reported count times
    # the sampling rate.
    for protocol, number in (("udp", 17), ("tcp", 6)):
        mine = [flow for flow in flows if flow["protocol"] == number]
        if not mine:
            checks.equal(f"{protocol} bytes counted", metric("ipfix_flow_bytes_total", exporter="127.0.0.1", protocol=protocol), None)
            continue
        for unit in ("bytes", "packets"):
            reported = sum(flow[unit] for flow in mine)
            checks.equal(f"{protocol} {unit} as reported",
                         metric(f"ipfix_flow_{unit}_total", exporter="127.0.0.1", protocol=protocol), reported)
            checks.equal(f"{protocol} {unit} estimated",
                         metric(f"ipfix_flow_estimated_{unit}_total", exporter="127.0.0.1", protocol=protocol),
                         reported * sampling)

    # The estimate for the counted flows is the traffic that was sent.
    counted = [flow for flow in flows if flow["protocol"] == 17 and flow["src_port"] != FLUSH_PORT]
    checks.equal("packets sent, as estimated from the counted flows",
                 sum(flow["packets"] * flow["sampling_rate"] for flow in counted),
                 (FLOWS4 + FLOWS6) * PACKETS_PER_FLOW)
    checks.equal("bytes sent, as estimated from the counted flows",
                 sum(flow["bytes"] * flow["sampling_rate"] for flow in counted),
                 PACKETS_PER_FLOW * (FLOWS4 * BYTES4 + FLOWS6 * BYTES6))


def seconds(text):
    """Turn a time written by the collector into seconds since 1970. A missing time is 0."""
    try:
        return datetime.fromisoformat(text).timestamp()
    except (TypeError, ValueError):
        return 0.0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--collector", required=True, help="path to the ipfix-collector binary")
    parser.add_argument("--sampling", type=int, default=1, help="make softflowd count one packet in N (default: every packet)")
    parser.add_argument("--ipfix-port", type=int, default=4739)
    parser.add_argument("--metrics-port", type=int, default=2112)
    args = parser.parse_args()
    if args.sampling < 1 or PACKETS_PER_FLOW % args.sampling:
        parser.error(f"--sampling must divide {PACKETS_PER_FLOW}")
    if not sys.platform.startswith("linux"):
        parser.error("this test runs on Linux only")
    for tool in ("softflowd", "softflowctl", "tcpdump", "ip"):
        if shutil.which(tool) is None:
            parser.error(f"{tool} is not installed")

    work = tempfile.mkdtemp(prefix="softflowd-test-")
    control_socket = os.path.join(work, "softflowd.ctl")
    flows_path = os.path.join(work, "flows.jsonl")
    capture_path = os.path.join(work, "export.pcap")
    logs = {name: os.path.join(work, name + ".log") for name in ("collector", "softflowd", "tcpdump")}
    metrics_url = f"http://127.0.0.1:{args.metrics_port}/metrics"

    softflowd_command = SUDO + [
        "softflowd", "-d",
        "-i", f"{INTERFACE_INDEX}:lo",
        "-n", f"127.0.0.1:{args.ipfix_port}",
        "-v", "10",
        "-c", control_socket,
    ]
    if args.sampling > 1:
        softflowd_command += ["-s", str(args.sampling)]
    softflowd_command.append(CAPTURE_FILTER)

    if shutil.which("dpkg-query"):
        print(f"softflowd package: {run(['dpkg-query', '-W', 'softflowd'], check=False).strip()}")
    print(f"softflowd command: {' '.join(softflowd_command)}", flush=True)

    checks = Checks()
    processes = []
    metrics, flows, exporter = {}, [], {}
    error = None
    try:
        for address in (f"{SRC4}/32", f"{DST4}/32"):
            run(SUDO + ["ip", "address", "replace", address, "dev", "lo"])
        for address in (f"{SRC6}/128", f"{DST6}/128"):
            run(SUDO + ["ip", "-6", "address", "replace", address, "dev", "lo", "nodad"])

        def start(name, command):
            with open(logs[name], "w") as log:
                process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
            processes.append((name, process))
            return process

        start("collector", [
            args.collector, "-debug",
            "-listen", f"127.0.0.1:{args.ipfix_port}",
            "-metrics", f"127.0.0.1:{args.metrics_port}",
            "-flows", flows_path,
        ])
        wait_for("the collector to serve its metrics", lambda: scrape(metrics_url) is not None)

        # tcpdump keeps the datagrams softflowd exports, to print them at the end.
        start("tcpdump", SUDO + ["tcpdump", "-i", "lo", "--immediate-mode", "-U", "-Z", "root", "-w", capture_path,
                                 f"udp and dst port {args.ipfix_port}"])
        wait_for("tcpdump to start", lambda: "listening on" in read_text(logs["tcpdump"]))

        softflowd = start("softflowd", softflowd_command)
        wait_for("softflowd to open its control socket", lambda: os.path.exists(control_socket))

        # The flows must start and end inside this window, give or take a second.
        started = time.time() - 1
        tcp_source_port = send_traffic(with_tcp=args.sampling == 1)
        finished = time.time() + 1

        # Wait until softflowd has seen the counted packets and its count has settled.
        counted = (FLOWS4 + FLOWS6) * PACKETS_PER_FLOW
        seen = [-1]

        def settled():
            counters = statistics(control_socket)
            total = counters["processed"] + counters["non_sampled"]
            previous, seen[0] = seen[0], total
            return total >= counted and total == previous

        wait_for("softflowd to read the packets", settled, timeout=30, pause=1)

        run(SUDO + ["softflowctl", "-c", control_socket, "expire-all"])
        exporter = statistics(control_socket)
        run(SUDO + ["softflowctl", "-c", control_socket, "shutdown"])
        softflowd.wait(timeout=20)

        def decoded():
            samples = scrape(metrics_url)
            return samples if samples.get('ipfix_flow_records_total{exporter="127.0.0.1"}', 0) >= exporter.get("records", 1) else None

        try:
            metrics = wait_for("the collector to decode every record", decoded, timeout=10)
        except RuntimeError:
            metrics = scrape(metrics_url)
        with open(flows_path, encoding="utf-8") as handle:
            flows = [json.loads(line) for line in handle]

        check(checks, args.sampling, exporter, metrics, flows, tcp_source_port, started, finished)
    except Exception as failure:  # reported below, with the diagnostics
        error = failure
    finally:
        for name, process in reversed(processes):
            if process.poll() is None:
                subprocess.run(SUDO + ["kill", str(process.pid)], check=False)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    subprocess.run(SUDO + ["kill", "-9", str(process.pid)], check=False)
        for address in (f"{SRC4}/32", f"{DST4}/32"):
            run(SUDO + ["ip", "address", "delete", address, "dev", "lo"], check=False)
        for address in (f"{SRC6}/128", f"{DST6}/128"):
            run(SUDO + ["ip", "-6", "address", "delete", address, "dev", "lo"], check=False)

    group("softflowd statistics", exporter.get("text", ""))
    group("collector metrics", "\n".join(f"{series} {int(value) if value.is_integer() else value}"
                                         for series, value in sorted(metrics.items()) if series.startswith("ipfix_")))
    group(f"first flows of {len(flows)}", "\n".join(json.dumps(flow) for flow in flows[:5]))
    try:
        datagrams = export_datagrams(capture_path)
    except OSError:
        datagrams = []
    group(f"the {len(datagrams)} datagrams softflowd exported, in hexadecimal", "\n".join(payload.hex() for payload in datagrams))

    if error is None and not checks.failures:
        counting = "every packet" if args.sampling == 1 else f"one packet in {args.sampling}"
        print(f"ok: {checks.passed} checks passed with softflowd counting {counting}")
        shutil.rmtree(work, ignore_errors=True)
        return 0

    for name, path in logs.items():
        group(f"{name} log", read_text(path))
    if error is not None:
        print(f"::error::the test could not finish: {error}")
    for failure in checks.failures:
        print(f"::error::{failure}")
    print(f"failed: {len(checks.failures)} checks failed, {checks.passed} passed; files kept in {work}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
