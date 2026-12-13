package metrics

import (
	"net/netip"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"ipfix-telemetry-collector/internal/ipfix"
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
	}
	for _, check := range checks {
		if check.got != check.want {
			t.Errorf("%s: got %v, want %v", check.name, check.got, check.want)
		}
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
