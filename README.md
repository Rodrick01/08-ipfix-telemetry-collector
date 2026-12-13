# 08-ipfix-telemetry-collector

[![ci](https://github.com/Rodrick01/08-ipfix-telemetry-collector/actions/workflows/ci.yml/badge.svg)](https://github.com/Rodrick01/08-ipfix-telemetry-collector/actions/workflows/ci.yml)

An IPFIX (RFC 7011) collector in Go. It receives flow records over UDP, decodes them,
exposes Prometheus counters and can write every flow as a line of JSON.

## What it does

- Keeps the templates of each exporter, per observation domain, and decodes the data
  records that use them. Variable-length and enterprise-specific elements are skipped by
  their length.
- Reads the elements a traffic report needs: addresses (IPv4 and IPv6), ports, protocol,
  byte and packet counts, interfaces, BGP AS numbers and flow start and end times.
- Counts the records that never arrived, from the sequence number of each exporter.
- Forgets a template that is not refreshed, as RFC 7011 asks of a collector on UDP, and
  handles template withdrawals.
- Counts options records and skips them.

The input is untrusted: anyone can send a datagram to the port. The decoder checks every
length before it reads, limits how many exporters and templates it remembers, and only
gives a place to a sender once it has sent a template. A fuzz test runs in CI.

## Run

```bash
go run ./cmd/ipfix-collector -flows stdout
python3 scripts/send_ipfix.py        # in another terminal: one message, two flows
curl -s localhost:2112/metrics | grep ipfix_
```

| Flag | Default | What it sets |
|---|---|---|
| `-listen` | `:4739` | UDP address to receive IPFIX on |
| `-metrics` | `:2112` | TCP address to serve `/metrics` on |
| `-flows` | `none` | Where flows go as JSON lines: `none`, `stdout` or a file |
| `-template-lifetime` | `30m` | How long a template is kept without being refreshed |

With Prometheus and Grafana:

```bash
docker compose up --build
```

A flow, as written by `-flows`:

```json
{"exporter":"192.0.2.1","observation_domain":1,"export_time":"2026-12-13T18:00:00Z","src_addr":"10.0.0.1","dst_addr":"10.0.0.2","src_port":51000,"dst_port":443,"protocol":6,"bytes":1500,"packets":3,"in_interface":0,"out_interface":0,"src_as":0,"dst_as":0}
```

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `ipfix_udp_packets_received_total` | | Datagrams read from the socket |
| `ipfix_messages_total` | `exporter` | Messages processed |
| `ipfix_parse_errors_total` | | Messages the decoder rejected |
| `ipfix_templates_received_total` | `exporter` | Templates accepted |
| `ipfix_templates_known` | | Templates held right now |
| `ipfix_flow_records_total` | `exporter` | Flow records decoded |
| `ipfix_flow_bytes_total` | `exporter`, `protocol` | Bytes the flows report |
| `ipfix_flow_packets_total` | `exporter`, `protocol` | Packets the flows report |
| `ipfix_records_lost_total` | `exporter` | Records missing by sequence number |
| `ipfix_sequence_resets_total` | `exporter` | Times a sequence number went backwards |
| `ipfix_data_sets_dropped_total` | `exporter` | Data sets that had no template |
| `ipfix_options_records_total` | `exporter` | Options records received |

No metric is labelled by flow address or port: every pair would become a time series.
Per-flow detail belongs in the JSON output. A sender that has not sent a template is
counted under `exporter="unknown"`.

## Tests

- The decoder: IPv4 and IPv6 flows, variable-length and enterprise fields, padding,
  withdrawals, options, template scope and expiry, sequence gaps and resets, malformed
  messages and the limits on remembered state.
- A fuzz test for the decoder. CI runs it for thirty seconds on every push.
- An end-to-end test that starts the collector, sends a message over UDP and reads the
  counters and the flow file.
- In CI, the container image is built, started and sent a real message.

`go test -bench=Decode ./internal/ipfix` measures the decoder. On one core of a desktop
CPU it handled about 1.9 million records per second.

## Limits

- UDP only. No TCP, SCTP or TLS transport.
- Options records are counted, not decoded. A sampling rate announced through them is not
  applied to the counts.
- NetFlow v9 is rejected.
- It has not been run against a router's exporter, only against messages built for the
  tests and by `scripts/send_ipfix.py`.

## Next

- Flows written to ClickHouse.
- Decoding of options records, to apply the sampling rate.
- A test against a real exporter.

## License

MIT. See [LICENSE](LICENSE).
