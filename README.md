# 08-ipfix-telemetry-collector

[![ci](https://github.com/Rodrick01/08-ipfix-telemetry-collector/actions/workflows/ci.yml/badge.svg)](https://github.com/Rodrick01/08-ipfix-telemetry-collector/actions/workflows/ci.yml)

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

- CI runs `gofmt`, `go vet`, `go build` and the container image build on every push.
- It has not been run against a real exporter.

## Run

```bash
go run ./cmd/ipfix-collector
curl localhost:2112/metrics
```

Or, with Prometheus and Grafana:

```bash
docker compose up --build
```

## Next

- A template cache per exporter and observation domain, with expiry.
- Real decoding of data records.
- Loss measured from the sequence number.
- Flows written to ClickHouse, with tests and a benchmark.
