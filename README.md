# 08-ipfix-telemetry-collector

Skeleton of an IPFIX (NetFlow v10) collector in Go.

**It receives and frames IPFIX messages. It does not decode flow records yet.**

## What it does today

- Listens on UDP 4739.
- Checks the IPFIX version, walks the sets of each message and tells template sets from
  data sets.
- Exposes Prometheus counters on `:2112/metrics`: packets received, parse errors, flows
  processed and bytes.
- Shuts down cleanly on SIGINT and SIGTERM.
- `docker-compose.yml` adds Prometheus and a Grafana dashboard with two panels.

## What it does not do yet

- Templates are not stored, so every data set is dropped.
- The per-flow byte counter is fed with placeholder values, not with decoded fields.
- No sequence number tracking and no options templates.
- No tests.

## Status

Checked on 2026-12-13 with Go 1.26.

- `go build ./...` and `go vet ./...` pass.
- It has not been run against a real exporter.
- The container image build is not verified. The Dockerfile uses the Go 1.22 image while
  `go.mod` asks for Go 1.25.

## Run

```bash
go run ./cmd/ipfix-collector
curl localhost:2112/metrics
```

## Next

- A template cache per exporter and observation domain, with expiry.
- Real decoding of data records.
- Loss measured from the sequence number.
- Flows written to ClickHouse, with tests and a benchmark.
