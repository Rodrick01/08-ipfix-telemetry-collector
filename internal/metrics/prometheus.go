// Package metrics holds the Prometheus metrics of the collector.
//
// No metric is labelled by flow address or port: every address pair would become a time
// series. The labels are the exporter and the IP protocol, which stay few.
package metrics

import (
	"net/netip"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"ipfix-telemetry-collector/internal/ipfix"
)

// unknownExporter labels the messages of a sender that has not sent a template. Without
// it, anyone could create a time series per source address.
const unknownExporter = "unknown"

var (
	// PacketsReceived counts the UDP datagrams read from the socket.
	PacketsReceived = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipfix_udp_packets_received_total",
		Help: "UDP datagrams received on the IPFIX port.",
	})

	// ParseErrors counts the messages that could not be decoded.
	ParseErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ipfix_parse_errors_total",
		Help: "IPFIX messages rejected by the decoder.",
	})

	// TemplatesKnown is the number of templates the decoder holds.
	TemplatesKnown = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ipfix_templates_known",
		Help: "Templates currently held by the decoder.",
	})

	messages = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_messages_total",
		Help: "IPFIX messages processed, including the ones cut short by an error.",
	}, []string{"exporter"})

	templates = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_templates_received_total",
		Help: "Template and options template records accepted.",
	}, []string{"exporter"})

	dataSetsDropped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_data_sets_dropped_total",
		Help: "Data sets dropped because their template is not known.",
	}, []string{"exporter"})

	flowRecords = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_flow_records_total",
		Help: "Flow records decoded.",
	}, []string{"exporter"})

	optionsRecords = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_options_records_total",
		Help: "Options data records received. They are counted and skipped.",
	}, []string{"exporter"})

	recordsLost = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_records_lost_total",
		Help: "Data records missing according to the sequence number.",
	}, []string{"exporter"})

	sequenceResets = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_sequence_resets_total",
		Help: "Times the sequence number of an exporter went backwards.",
	}, []string{"exporter"})

	flowBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_flow_bytes_total",
		Help: "Bytes reported by the flow records.",
	}, []string{"exporter", "protocol"})

	flowPackets = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_flow_packets_total",
		Help: "Packets reported by the flow records.",
	}, []string{"exporter", "protocol"})
)

// Observe records what one decoded message carried.
func Observe(exporter netip.Addr, result ipfix.Result) {
	label := unknownExporter
	if result.KnownExporter {
		label = exporter.Unmap().String()
	}

	messages.WithLabelValues(label).Inc()
	templates.WithLabelValues(label).Add(float64(result.Templates))
	dataSetsDropped.WithLabelValues(label).Add(float64(result.DroppedDataSets))
	flowRecords.WithLabelValues(label).Add(float64(len(result.Flows)))
	optionsRecords.WithLabelValues(label).Add(float64(result.OptionsRecords))
	recordsLost.WithLabelValues(label).Add(float64(result.LostRecords))
	if result.SequenceReset {
		sequenceResets.WithLabelValues(label).Inc()
	}

	for i := range result.Flows {
		protocol := protocolName(result.Flows[i].Protocol)
		flowBytes.WithLabelValues(label, protocol).Add(float64(result.Flows[i].Bytes))
		flowPackets.WithLabelValues(label, protocol).Add(float64(result.Flows[i].Packets))
	}
}

// protocolName maps the common IP protocol numbers to a name and the rest to "other", so
// the label takes few values.
func protocolName(protocol uint8) string {
	switch protocol {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	case 58:
		return "icmpv6"
	default:
		return "other"
	}
}
