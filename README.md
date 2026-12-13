# 08-ipfix-telemetry-collector

[![ci](https://github.com/Rodrick01/08-ipfix-telemetry-collector/actions/workflows/ci.yml/badge.svg)](https://github.com/Rodrick01/08-ipfix-telemetry-collector/actions/workflows/ci.yml)

An IPFIX (RFC 7011) collector in Go. It receives flow records over UDP, decodes them,
exposes Prometheus counters and can write every flow as a line of JSON. When an exporter
samples, it learns the sampling rate and reports an estimate of the traffic next to the
counts the exporter sent.

## What it does

- Keeps the templates of each exporter, per observation domain, and decodes the data
  records that use them. Variable-length and enterprise-specific elements are skipped by
  their length.
- Reads the elements a traffic report needs: addresses (IPv4 and IPv6), ports, protocol,
  byte and packet counts, interfaces, BGP AS numbers and flow start and end times. The
  times can come as dates or as uptime of the exporter.
- Learns the sampling rate of each exporter from its options records, or from the flow
  records when it is there, and notes on every flow the rate that applies to it. See
  [Sampling](#sampling).
- Counts the records that never arrived, from the sequence number of each exporter.
- Forgets a template that is not refreshed, as RFC 7011 asks of a collector on UDP, and
  handles template withdrawals. Sampling rates expire the same way.

The input is untrusted: anyone can send a datagram to the port. The decoder checks every
length before it reads, limits how many exporters, templates and sampling rates it
remembers, and only gives a place to a sender once it has sent a template. A fuzz test
runs in CI.

## Run

```bash
go run ./cmd/ipfix-collector -flows stdout
python3 scripts/send_ipfix.py        # in another terminal: one message, two flows
curl -s localhost:2112/metrics | grep '^ipfix_flow'
```

Without flags the collector listens on every interface. To keep it on the loopback
interface, which on Windows also avoids the firewall asking for permission, give it the
addresses:

```bash
go run ./cmd/ipfix-collector -listen 127.0.0.1:4739 -metrics 127.0.0.1:2112 -flows stdout
```

The same three steps in PowerShell:

```powershell
go run ./cmd/ipfix-collector -listen 127.0.0.1:4739 -metrics 127.0.0.1:2112 -flows stdout
python scripts/send_ipfix.py         # in another terminal
curl.exe -s http://127.0.0.1:2112/metrics | Select-String '^ipfix_flow'
```

The script sends 1500 bytes of TCP in 3 packets and 120 bytes of UDP in 2 packets. The
collector prints the two flows and the last command shows:

```
ipfix_flow_bytes_total{exporter="127.0.0.1",protocol="tcp"} 1500
ipfix_flow_bytes_total{exporter="127.0.0.1",protocol="udp"} 120
ipfix_flow_estimated_bytes_total{exporter="127.0.0.1",protocol="tcp"} 1500
ipfix_flow_estimated_bytes_total{exporter="127.0.0.1",protocol="udp"} 120
ipfix_flow_estimated_packets_total{exporter="127.0.0.1",protocol="tcp"} 3
ipfix_flow_estimated_packets_total{exporter="127.0.0.1",protocol="udp"} 2
ipfix_flow_packets_total{exporter="127.0.0.1",protocol="tcp"} 3
ipfix_flow_packets_total{exporter="127.0.0.1",protocol="udp"} 2
ipfix_flow_records_total{exporter="127.0.0.1"} 2
ipfix_flow_records_without_sampling_rate_total{exporter="127.0.0.1"} 2
```

`python3 scripts/send_ipfix.py --sampling 100` sends the same two flows from an exporter
that says it counted one packet in 100. The reported counters grow by the same 1500 and
120 bytes, and the estimated ones by 150000 and 12000.

| Flag | Default | What it sets |
|---|---|---|
| `-listen` | `:4739` | UDP address to receive IPFIX on |
| `-metrics` | `:2112` | TCP address to serve `/metrics` on |
| `-flows` | `none` | Where flows go as JSON lines: `none`, `stdout` or a file |
| `-template-lifetime` | `30m` | How long a template or a sampling rate is kept without being refreshed |
| `-debug` | off | Log every message received and why a message was rejected |

With Prometheus and Grafana:

```bash
docker compose up --build
```

A flow, as written by `-flows`:

```json
{"exporter":"127.0.0.1","observation_domain":1,"export_time":"2026-12-13T20:44:45Z","src_addr":"10.0.0.1","dst_addr":"10.0.0.2","src_port":51000,"dst_port":443,"protocol":6,"bytes":1500,"packets":3,"sampling_rate":100,"in_interface":0,"out_interface":0,"src_as":0,"dst_as":0,"start":"2026-12-13T20:44:42.544Z","end":"2026-12-13T20:44:44.544Z"}
```

`bytes` and `packets` are always what the exporter reported. `sampling_rate` says how it
picked the packets it counted: 100 means one packet in 100, so this flow stands for about
150000 bytes; 1 means every packet; 0 means the exporter announced no rate.

## Sampling

An exporter that samples one packet in N reports the bytes and packets of the sampled
packets only. The collector reads how the exporter sampled from these elements of the
IANA IPFIX registry, in options records and in flow records:

| Element | Read as |
|---|---|
| `samplingPacketInterval` (305) with `samplingPacketSpace` (306) | (interval + space) / interval |
| `samplingSize` (309) with `samplingPopulation` (310) | population / size |
| `samplingProbability` (311) | 1 / probability |
| `samplingInterval` (34), `samplerRandomInterval` (50) | one packet in that many |
| `selectorId` (302), `samplerId` (48) | which selector a rate belongs to |

The rate of a flow is the one in its own record; else the one announced for the selector
the flow names; else the one announced, without naming a selector, for the exporter and
observation domain. A rate is kept per exporter and observation domain, at most 64 of
them, and expires like a template.

The counters keep what the exporters reported, and the estimate goes to separate
`ipfix_flow_estimated_*` counters, because the reported numbers are exact while the
estimate depends on a rate that can be missing or arrive late. Scaling the existing
counters in place would have put both kinds of number under one name, and the values of
an exporter would have changed meaning the moment its announcement arrived.

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `ipfix_udp_packets_received_total` | | Datagrams read from the socket |
| `ipfix_messages_total` | `exporter` | Messages processed |
| `ipfix_parse_errors_total` | | Messages the decoder rejected |
| `ipfix_templates_received_total` | `exporter` | Templates accepted |
| `ipfix_templates_known` | | Templates held right now |
| `ipfix_flow_records_total` | `exporter` | Flow records decoded |
| `ipfix_flow_bytes_total` | `exporter`, `protocol` | Bytes as the flows report them, not scaled: for an exporter that samples, the sampled packets only |
| `ipfix_flow_packets_total` | `exporter`, `protocol` | Packets as the flows report them, not scaled |
| `ipfix_flow_estimated_bytes_total` | `exporter`, `protocol` | Bytes of each flow multiplied by its sampling rate |
| `ipfix_flow_estimated_packets_total` | `exporter`, `protocol` | Packets of each flow multiplied by its sampling rate |
| `ipfix_sampling_rate` | `exporter` | Rate of the latest flow record: one packet in this many, 1 for every packet, 0 when none was announced |
| `ipfix_flow_records_without_sampling_rate_total` | `exporter` | Flow records that had no rate and entered the estimate unscaled |
| `ipfix_records_lost_total` | `exporter` | Records missing by sequence number |
| `ipfix_sequence_resets_total` | `exporter` | Times a sequence number went backwards |
| `ipfix_data_sets_dropped_total` | `exporter` | Data sets that had no template |
| `ipfix_options_records_total` | `exporter` | Options records received |

For the traffic an exporter saw, read the estimated counters: they equal the reported
ones for an exporter that does not sample. `ipfix_sampling_rate` shows at a glance which
exporters sample, and the ratio of an estimated counter to its reported one is the rate
in effect over any period.

No metric is labelled by flow address or port: every pair would become a time series.
Per-flow detail belongs in the JSON output. A sender that has not sent a template is
counted under `exporter="unknown"`.

## Tests

- The decoder: IPv4 and IPv6 flows, variable-length and enterprise fields, padding,
  withdrawals, options, template scope and expiry, sequence gaps and resets, malformed
  messages and the limits on remembered state.
- Sampling: each way of announcing a rate, rates for a whole exporter and by selector,
  expiry, the limit on remembered rates, and announcements that give no usable rate. One
  case is the example of RFC 5476 section 6.5.2.1.
- An export captured from softflowd 1.1.1, kept in `internal/ipfix/testdata`.
- A fuzz test for the decoder, which also writes what it decodes as JSON. CI runs it for
  thirty seconds on every push.
- An end-to-end test that starts the collector, sends two messages over UDP and reads the
  counters and the flow file.
- In CI, the container image is built, started and sent the two forms of the demo
  message.
- In CI, [softflowd](https://github.com/irino/softflowd) watches the loopback interface of
  the runner and exports IPFIX to the collector while `scripts/softflowd_test.py` sends
  traffic it can count: 20 packets on each of 100 IPv4 and 20 IPv6 UDP flows. The job
  fails unless no message was rejected, nothing was reported lost, every record softflowd
  says it exported was decoded, and each of those flows accounts for exactly the packets
  and bytes that were sent, with its addresses, ports, interface and times. It runs
  twice. With every packet counted, a TCP connection is added and must show up in both
  directions. With `softflowd -s 10`, every flow must carry a sampling rate of 10, and
  each counted flow must report 2 packets and be estimated at the 20 that were sent.

The first run against softflowd failed on two things the tests built by hand had not
covered: flow times given as uptime of the exporter, and sequence numbers that count the
records of their own message, where RFC 7011 counts the records sent before it. The
decoder now dates those flows and works out which way an exporter counts.

To run the same test on a Linux machine with softflowd and tcpdump installed (it uses
sudo to run them and to add two documentation addresses to the loopback interface for the
time of the test):

```bash
go build -o ipfix-collector ./cmd/ipfix-collector
python3 scripts/softflowd_test.py --collector ./ipfix-collector --sampling 10
```

`go test -bench=Decode ./internal/ipfix` measures the decoder, and CI runs it on every
push. On GitHub-hosted runners a message of 20 records took between 1.3 and 2
microseconds on one core, depending on the machine; the log of each run has the current
figure.

## Limits

Scope: IPFIX over UDP. NetFlow v9 messages are rejected, and there is no TCP, SCTP or
TLS transport. That is what the project covers, not work left undone.

- It has been run against softflowd 1.1.1 and against messages built for the tests and by
  `scripts/send_ipfix.py`. It has not been run against a router.
- An exporter that samples without saying so is counted as if it did not: its flows show
  `sampling_rate` 0 and are counted in `ipfix_flow_records_without_sampling_rate_total`.
  The same goes for the flows that arrive before the announcement.
- A rate announced without a selector is applied to the whole observation domain, even if
  the options record scopes it to an interface or a line card.
- Not turned into a rate: time-based sampling, filters and hash-based selection,
  `samplingPacketInterval` without `samplingPacketSpace`, and PSAMP selection sequences
  (`selectionSequenceId`).
- The estimate is the count multiplied by the rate. No error margin is computed.
- softflowd numbers its messages differently from RFC 7011, so the decoder accepts both
  ways and decides per exporter. If the first message that tells them apart comes right
  after a loss of just the wrong size, that loss is missed and the next gap is measured
  wrong before the decision is corrected.
- Flow times in microseconds or nanoseconds are not read, and neither are the reverse
  counters of bidirectional flows (RFC 5103).
- At most 1024 exporters are remembered at a time, but the metric series of an exporter
  that went away stay until the collector restarts.

## Next

- Flows written to ClickHouse.
- A test against a router's exporter.
- Dropping the series of exporters that went away.

## License

MIT. See [LICENSE](LICENSE).
