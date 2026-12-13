// Package metrics holds the Prometheus metrics of the collector.
//
// No metric is labelled by flow address or port: every address pair would become a time
// series. The labels are the exporter and the IP protocol, which stay few.
//
// Traffic is counted twice. The ipfix_flow_bytes_total and ipfix_flow_packets_total
// counters add up what the flow records say, which for an exporter that samples is the
// sampled packets only. The ipfix_flow_estimated_* counters add up the same numbers
// multiplied by the sampling rate of each flow.
package metrics

import (
	"net/netip"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/Rodrick01/08-ipfix-telemetry-collector/internal/ipfix"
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

	flowRecordsWithoutRate = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_flow_records_without_sampling_rate_total",
		Help: "Flow records decoded while the exporter had announced no sampling rate for them. They enter the estimates unscaled.",
	}, []string{"exporter"})

	optionsRecords = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_options_records_total",
		Help: "Options data records received. The sampling rate is read from the ones that announce it.",
	}, []string{"exporter"})

	recordsLost = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_records_lost_total",
		Help: "Data records missing according to the sequence number.",
	}, []string{"exporter"})

	sequenceResets = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_sequence_resets_total",
		Help: "Times the sequence number of an exporter went backwards.",
	}, []string{"exporter"})

	samplingRate = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ipfix_sampling_rate",
		Help: "Sampling rate of the latest flow record of the exporter: it counted one packet in this many. 1 means every packet, 0 that it announced no rate.",
	}, []string{"exporter"})

	flowBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_flow_bytes_total",
		Help: "Bytes as the flow records report them, not scaled. For an exporter that samples, these are the bytes of the sampled packets only.",
	}, []string{"exporter", "protocol"})

	flowPackets = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_flow_packets_total",
		Help: "Packets as the flow records report them, not scaled. For an exporter that samples, these are the sampled packets only.",
	}, []string{"exporter", "protocol"})

	flowEstimatedBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_flow_estimated_bytes_total",
		Help: "Estimate of the bytes the exporter saw: the bytes of each flow record multiplied by its sampling rate.",
	}, []string{"exporter", "protocol"})

	flowEstimatedPackets = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "ipfix_flow_estimated_packets_total",
		Help: "Estimate of the packets the exporter saw: the packets of each flow record multiplied by its sampling rate.",
	}, []string{"exporter", "protocol"})
)

// The values of the protocol label: the common IP protocols by name and "other" for the
// rest, so the label takes few values.
var protocolNames = [...]string{"other", "icmp", "tcp", "udp", "gre", "esp", "icmpv6"}

// protocolIndex returns the position in protocolNames of an IP protocol number.
func protocolIndex(protocol uint8) int {
	switch protocol {
	case 1:
		return 1
	case 6:
		return 2
	case 17:
		return 3
	case 47:
		return 4
	case 50:
		return 5
	case 58:
		return 6
	default:
		return 0
	}
}

// traffic adds up the flows of one message that share a protocol.
type traffic struct {
	flows            int
	bytes            float64
	packets          float64
	estimatedBytes   float64
	estimatedPackets float64
}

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
	// Adding zero makes the series exist from the first message, like the other counters.
	resets := 0.0
	if result.SequenceReset {
		resets = 1
	}
	sequenceResets.WithLabelValues(label).Add(resets)
	if len(result.Flows) == 0 {
		return
	}

	var byProtocol [len(protocolNames)]traffic
	withoutRate := 0
	for i := range result.Flows {
		flow := &result.Flows[i]
		if flow.SamplingRate == 0 {
			withoutRate++
		}
		scale := flow.Scale()

		sum := &byProtocol[protocolIndex(flow.Protocol)]
		sum.flows++
		sum.bytes += float64(flow.Bytes)
		sum.packets += float64(flow.Packets)
		sum.estimatedBytes += float64(flow.Bytes) * scale
		sum.estimatedPackets += float64(flow.Packets) * scale
	}

	for index, sum := range byProtocol {
		if sum.flows == 0 {
			continue
		}
		protocol := protocolNames[index]
		flowBytes.WithLabelValues(label, protocol).Add(sum.bytes)
		flowPackets.WithLabelValues(label, protocol).Add(sum.packets)
		flowEstimatedBytes.WithLabelValues(label, protocol).Add(sum.estimatedBytes)
		flowEstimatedPackets.WithLabelValues(label, protocol).Add(sum.estimatedPackets)
	}
	flowRecordsWithoutRate.WithLabelValues(label).Add(float64(withoutRate))
	samplingRate.WithLabelValues(label).Set(result.Flows[len(result.Flows)-1].SamplingRate)
}
