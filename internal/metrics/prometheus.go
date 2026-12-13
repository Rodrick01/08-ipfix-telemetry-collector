// Package metrics holds the Prometheus metrics of the collector.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// PacketsReceived counts the UDP datagrams read from the socket.
	PacketsReceived = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipfix_udp_packets_received_total",
		Help: "UDP datagrams received on the IPFIX port.",
	})

	// ParseErrors counts the messages that could not be parsed.
	ParseErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipfix_parse_errors_total",
		Help: "IPFIX messages rejected by the parser.",
	})

	// DataSetsDropped counts the data sets that arrived without a known template.
	DataSetsDropped = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipfix_data_sets_dropped_total",
		Help: "Data sets dropped because their template is not known.",
	})

	// FlowsProcessed counts the data sets that matched a template.
	FlowsProcessed = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipfix_flows_processed_total",
		Help: "Data sets matched to a template.",
	})

	// BytesProcessed is not fed yet: it needs the records to be decoded.
	BytesProcessed = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_bytes_processed_total",
		Help: "Bytes reported by the decoded flow records.",
	}, []string{"src_ip", "dst_ip"})
)
