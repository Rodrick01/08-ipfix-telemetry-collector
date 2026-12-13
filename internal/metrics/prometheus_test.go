package metrics

import (
	"net/netip"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/Rodrick01/08-ipfix-telemetry-collector/internal/ipfix"
)

func TestObserveLabelsByExporterAndProtocol(t *testing.T) {
	exporter := netip.MustParseAddr("198.51.100.7")
	result := ipfix.Result{
		KnownExporter:   true,
		Templates:       1,
		DroppedDataSets: 2,
		LostRecords:     5,
		SequenceReset:   true,
		OptionsRecords:  3,
		Flows: []ipfix.Flow{
			{Protocol: 6, Bytes: 1500, Packets: 3},
			{Protocol: 6, Bytes: 500, Packets: 1},
			{Protocol: 17, Bytes: 120, Packets: 1},
			{Protocol: 132, Bytes: 40, Packets: 1},
		},
	}

	Observe(exporter, result)

	checks := []struct {
		name string
		got  float64
		want float64
	}{
		{"messages", testutil.ToFloat64(messages.WithLabelValues("198.51.100.7")), 1},
		{"templates", testutil.ToFloat64(templates.WithLabelValues("198.51.100.7")), 1},
		{"dropped data sets", testutil.ToFloat64(dataSetsDropped.WithLabelValues("198.51.100.7")), 2},
		{"flow records", testutil.ToFloat64(flowRecords.WithLabelValues("198.51.100.7")), 4},
		{"options records", testutil.ToFloat64(optionsRecords.WithLabelValues("198.51.100.7")), 3},
		{"lost records", testutil.ToFloat64(recordsLost.WithLabelValues("198.51.100.7")), 5},
		{"sequence resets", testutil.ToFloat64(sequenceResets.WithLabelValues("198.51.100.7")), 1},
		{"tcp bytes", testutil.ToFloat64(flowBytes.WithLabelValues("198.51.100.7", "tcp")), 2000},
		{"tcp packets", testutil.ToFloat64(flowPackets.WithLabelValues("198.51.100.7", "tcp")), 4},
		{"udp bytes", testutil.ToFloat64(flowBytes.WithLabelValues("198.51.100.7", "udp")), 120},
		{"other bytes", testutil.ToFloat64(flowBytes.WithLabelValues("198.51.100.7", "other")), 40},
		// Without a sampling rate the estimate is the reported count.
		{"tcp bytes estimated", testutil.ToFloat64(flowEstimatedBytes.WithLabelValues("198.51.100.7", "tcp")), 2000},
		{"flow records without a rate", testutil.ToFloat64(flowRecordsWithoutRate.WithLabelValues("198.51.100.7")), 4},
	}
	for _, check := range checks {
		if check.got != check.want {
			t.Errorf("%s: got %v, want %v", check.name, check.got, check.want)
		}
	}
}

func TestObserveKeepsReportedAndEstimatedTrafficApart(t *testing.T) {
	exporter := netip.MustParseAddr("198.51.100.8")
	value := func(counter *prometheus.CounterVec, protocol string) float64 {
		return testutil.ToFloat64(counter.WithLabelValues("198.51.100.8", protocol))
	}

	// The exporter samples one packet in 100 and has announced it for the TCP flows. The
	// UDP flow arrived without a rate.
	Observe(exporter, ipfix.Result{
		KnownExporter: true,
		Flows: []ipfix.Flow{
			{Protocol: 17, Bytes: 120, Packets: 1},
			{Protocol: 6, Bytes: 1500, Packets: 3, SamplingRate: 100},
			{Protocol: 6, Bytes: 500, Packets: 1, SamplingRate: 100},
		},
	})

	checks := []struct {
		name string
		got  float64
		want float64
	}{
		{"tcp bytes as reported", value(flowBytes, "tcp"), 2000},
		{"tcp packets as reported", value(flowPackets, "tcp"), 4},
		{"tcp bytes estimated", value(flowEstimatedBytes, "tcp"), 200000},
		{"tcp packets estimated", value(flowEstimatedPackets, "tcp"), 400},
		{"udp bytes as reported", value(flowBytes, "udp"), 120},
		{"udp bytes estimated", value(flowEstimatedBytes, "udp"), 120},
		{"udp packets estimated", value(flowEstimatedPackets, "udp"), 1},
		{"flow records without a rate", testutil.ToFloat64(flowRecordsWithoutRate.WithLabelValues("198.51.100.8")), 1},
		{"sampling rate", testutil.ToFloat64(samplingRate.WithLabelValues("198.51.100.8")), 100},
	}
	for _, check := range checks {
		if check.got != check.want {
			t.Errorf("%s: got %v, want %v", check.name, check.got, check.want)
		}
	}

	// A later message without a rate brings the gauge back to zero, and one that says
	// every packet is counted sets it to one.
	Observe(exporter, ipfix.Result{KnownExporter: true, Flows: []ipfix.Flow{{Protocol: 6, Bytes: 40, Packets: 1}}})
	if got := testutil.ToFloat64(samplingRate.WithLabelValues("198.51.100.8")); got != 0 {
		t.Errorf("got a sampling rate of %v after a flow without one, want 0", got)
	}
	Observe(exporter, ipfix.Result{KnownExporter: true, Flows: []ipfix.Flow{{Protocol: 6, Bytes: 40, Packets: 1, SamplingRate: 1}}})
	if got := testutil.ToFloat64(samplingRate.WithLabelValues("198.51.100.8")); got != 1 {
		t.Errorf("got a sampling rate of %v after an unsampled flow, want 1", got)
	}
	if got, want := value(flowEstimatedBytes, "tcp"), 200080.0; got != want {
		t.Errorf("got %v estimated tcp bytes, want %v", got, want)
	}
}

func TestObserveDoesNotLabelUnknownSenders(t *testing.T) {
	// Touching the shared label first makes its series exist before the count is taken.
	before := testutil.ToFloat64(messages.WithLabelValues(unknownExporter))
	seriesBefore := testutil.CollectAndCount(messages)

	// Senders that never sent a template must not get a time series each.
	for _, addr := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		Observe(netip.MustParseAddr(addr), ipfix.Result{DroppedDataSets: 1})
	}

	if got := testutil.ToFloat64(messages.WithLabelValues(unknownExporter)) - before; got != 3 {
		t.Errorf("got %v messages under the shared label, want 3", got)
	}
	if got := testutil.CollectAndCount(messages); got != seriesBefore {
		t.Errorf("got %d series for the messages counter, want the %d there were", got, seriesBefore)
	}
}

func TestObserveUnmapsIPv4InIPv6(t *testing.T) {
	Observe(netip.MustParseAddr("::ffff:192.0.2.55"), ipfix.Result{KnownExporter: true})

	if got := testutil.ToFloat64(messages.WithLabelValues("192.0.2.55")); got != 1 {
		t.Errorf("got %v, want the address labelled as plain IPv4", got)
	}
}
