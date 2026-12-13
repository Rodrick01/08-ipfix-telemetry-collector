package ipfix

import (
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

// oneFlow is a record laid out as v4Fields: 1500 bytes of TCP in 3 packets.
var oneFlow = v4Record("10.0.0.1", "10.0.0.2", 51000, 443, 6, 1500, 3)

// streamSampling builds the sets that announce systematic count-based sampling for a
// whole stream: an options template scoped by meteringProcessId and one record of it.
func streamSampling(interval, space uint64) (template, data []byte) {
	template = set(optionsTemplateSetID, optionsTemplateRecord(300, 1,
		Field{ID: 143, Length: 4}, // meteringProcessId, the scope
		Field{ID: ieSamplingPacketInterval, Length: 4},
		Field{ID: ieSamplingPacketSpace, Length: 4},
	))
	data = set(300, join(octets(4, 4242), octets(4, interval), octets(4, space)))
	return template, data
}

// rates returns the sampling rate of each flow.
func rates(flows []Flow) []float64 {
	out := make([]float64, len(flows))
	for i := range flows {
		out[i] = flows[i].SamplingRate
	}
	return out
}

func TestSamplingRateAnnouncedForTheStream(t *testing.T) {
	d := NewDecoder(0)
	template, data := streamSampling(1, 9) // one packet taken, nine skipped
	flows := set(256, oneFlow)

	// The flow ahead of the announcement has no rate yet. The one after it has, and so
	// have the flows of later messages.
	result := mustDecode(t, d, message(0, 1, v4Template(), flows, template, data, flows), exporterA)
	if result.OptionsRecords != 1 {
		t.Fatalf("got %d options records, want 1", result.OptionsRecords)
	}
	if got := rates(result.Flows); !slices.Equal(got, []float64{0, 10}) {
		t.Fatalf("got rates %v, want [0 10]", got)
	}
	result = mustDecode(t, d, message(3, 1, flows), exporterA)
	if got := rates(result.Flows); !slices.Equal(got, []float64{10}) {
		t.Fatalf("got rates %v in the next message, want [10]", got)
	}

	// The counts stay as the exporter sent them.
	if flow := result.Flows[0]; flow.Bytes != 1500 || flow.Packets != 3 || flow.Scale() != 10 {
		t.Errorf("got bytes=%d packets=%d scale=%v, want 1500, 3 and 10", flow.Bytes, flow.Packets, flow.Scale())
	}

	// The rate belongs to the exporter and observation domain that announced it.
	result = mustDecode(t, d, message(0, 1, v4Template(), flows), exporterB)
	if got := rates(result.Flows); !slices.Equal(got, []float64{0}) {
		t.Errorf("got rates %v for another exporter, want [0]", got)
	}
	result = mustDecode(t, d, message(0, 2, v4Template(), flows), exporterA)
	if got := rates(result.Flows); !slices.Equal(got, []float64{0}) {
		t.Errorf("got rates %v for another observation domain, want [0]", got)
	}
}

func TestFlowWithoutAnnouncementHasNoRate(t *testing.T) {
	d := NewDecoder(0)

	result := mustDecode(t, d, message(0, 1, v4Template(), set(256, oneFlow)), exporterA)

	flow := result.Flows[0]
	if flow.SamplingRate != 0 || flow.Scale() != 1 {
		t.Errorf("got rate %v and scale %v, want 0 and 1", flow.SamplingRate, flow.Scale())
	}
}

// TestSamplingRateBySelector starts from the example of RFC 5476 section 6.5.2.1:
// selector 15 takes one packet in ten, described in fields of one octet.
func TestSamplingRateBySelector(t *testing.T) {
	d := NewDecoder(0)

	countBased := set(optionsTemplateSetID, optionsTemplateRecord(263, 1,
		Field{ID: ieSelectorID, Length: 4}, // the scope
		Field{ID: 304, Length: 1},          // selectorAlgorithm
		Field{ID: ieSamplingPacketInterval, Length: 1},
		Field{ID: ieSamplingPacketSpace, Length: 1},
	))
	selector15 := set(263, []byte{0, 0, 0, 15, 1, 1, 9})

	// Selector 17 takes 2 packets at random out of every 50.
	nOutOfN := set(optionsTemplateSetID, optionsTemplateRecord(265, 1,
		Field{ID: ieSelectorID, Length: 4},
		Field{ID: 304, Length: 1},
		Field{ID: ieSamplingSize, Length: 1},
		Field{ID: ieSamplingPopulation, Length: 1},
	))
	selector17 := set(265, []byte{0, 0, 0, 17, 3, 2, 50})

	// Flows of template 257 name their selector.
	named := set(templateSetID, templateRecord(257, slices.Concat(v4Fields, []Field{{ID: ieSelectorID, Length: 4}})...))
	by := func(selector uint64) []byte { return join(oneFlow, octets(4, selector)) }

	mustDecode(t, d, message(0, 1, v4Template(), named, countBased, selector15, nOutOfN, selector17), exporterA)
	result := mustDecode(t, d, message(2, 1, set(257, by(15), by(17), by(99)), set(256, oneFlow)), exporterA)

	// Selector 99 was never described, and the last flow names no selector.
	if got := rates(result.Flows); !slices.Equal(got, []float64{10, 25, 0, 0}) {
		t.Errorf("got rates %v, want [10 25 0 0]", got)
	}
}

// TestSamplingRateBySamplerID uses the deprecated elements that some exporters still
// send: samplerId names the sampler and samplerRandomInterval gives its rate.
func TestSamplingRateBySamplerID(t *testing.T) {
	d := NewDecoder(0)

	samplers := set(optionsTemplateSetID, optionsTemplateRecord(300, 1,
		Field{ID: ieSamplerID, Length: 1}, // the scope
		Field{ID: 49, Length: 1},          // samplerMode
		Field{ID: ieSamplerRandomInterval, Length: 4},
	))
	sampler3 := set(300, join([]byte{3, 2}, octets(4, 1000)))
	named := set(templateSetID, templateRecord(257, slices.Concat(v4Fields, []Field{{ID: ieSamplerID, Length: 1}})...))

	result := mustDecode(t, d, message(0, 1, named, samplers, sampler3, set(257, join(oneFlow, []byte{3}))), exporterA)

	if got := rates(result.Flows); !slices.Equal(got, []float64{1000}) {
		t.Errorf("got rates %v, want [1000]", got)
	}
}

// TestSamplingMethods puts the sampling elements in the flow record itself, one method
// at a time.
func TestSamplingMethods(t *testing.T) {
	float64Octets := func(value float64) []byte { return octets(8, math.Float64bits(value)) }
	float32Octets := func(value float32) []byte { return octets(4, uint64(math.Float32bits(value))) }

	interval := []Field{{ID: ieSamplingInterval, Length: 4}}
	countBased := []Field{{ID: ieSamplingPacketInterval, Length: 4}, {ID: ieSamplingPacketSpace, Length: 4}}
	nOutOfN := []Field{{ID: ieSamplingSize, Length: 4}, {ID: ieSamplingPopulation, Length: 4}}
	probability := []Field{{ID: ieSamplingProbability, Length: 8}}

	tests := []struct {
		name   string
		fields []Field
		values []byte
		want   float64
	}{
		{"samplingInterval", interval, octets(4, 100), 100},
		{"samplingInterval of one", interval, octets(4, 1), 1},
		{"samplerRandomInterval", []Field{{ID: ieSamplerRandomInterval, Length: 2}}, octets(2, 512), 512},
		{"one taken, nine skipped", countBased, join(octets(4, 1), octets(4, 9)), 10},
		{"two taken, five skipped", countBased, join(octets(4, 2), octets(4, 5)), 3.5},
		{"every packet taken", countBased, join(octets(4, 1), octets(4, 0)), 1},
		{"one out of 4096", nOutOfN, join(octets(4, 1), octets(4, 4096)), 4096},
		{"probability", probability, float64Octets(0.01), 100},
		{"probability as a float32", []Field{{ID: ieSamplingProbability, Length: 4}}, float32Octets(0.25), 4},

		// Announcements that give no rate.
		{"samplingInterval of zero", interval, octets(4, 0), 0},
		{"no packet taken", countBased, join(octets(4, 0), octets(4, 9)), 0},
		{"interval without space", []Field{{ID: ieSamplingPacketInterval, Length: 4}}, octets(4, 10), 0},
		{"population below the size", nOutOfN, join(octets(4, 10), octets(4, 1)), 0},
		{"probability of zero", probability, float64Octets(0), 0},
		{"probability above one", probability, float64Octets(1.5), 0},
		{"probability that is not a number", probability, float64Octets(math.NaN()), 0},
		{"probability too small to be true", probability, float64Octets(1e-12), 0},
		{"probability of the wrong length", []Field{{ID: ieSamplingProbability, Length: 2}}, octets(2, 1), 0},
		{"interval wider than the element", []Field{{ID: ieSamplingInterval, Length: 8}}, octets(8, 1<<40), 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := NewDecoder(0)
			template := set(templateSetID, templateRecord(256, slices.Concat(v4Fields, tt.fields)...))

			result := mustDecode(t, d, message(0, 1, template, set(256, join(oneFlow, tt.values))), exporterA)

			if got := rates(result.Flows); !slices.Equal(got, []float64{tt.want}) {
				t.Errorf("got rates %v, want [%v]", got, tt.want)
			}
		})
	}
}

func TestRateInTheFlowRecordComesFirst(t *testing.T) {
	d := NewDecoder(0)
	template, data := streamSampling(1, 9)
	own := set(templateSetID, templateRecord(257, slices.Concat(v4Fields, []Field{{ID: ieSamplingInterval, Length: 4}})...))

	result := mustDecode(t, d, message(0, 1, v4Template(), own, template, data,
		set(257, join(oneFlow, octets(4, 100)), join(oneFlow, octets(4, 0))),
	), exporterA)

	// The second record carries a rate of zero, which says nothing: the rate of the
	// stream applies.
	if got := rates(result.Flows); !slices.Equal(got, []float64{100, 10}) {
		t.Errorf("got rates %v, want [100 10]", got)
	}
}

func TestUnusableAnnouncementForgetsTheRate(t *testing.T) {
	d := NewDecoder(0)
	template, data := streamSampling(1, 9)
	_, unusable := streamSampling(0, 0)
	flows := set(256, oneFlow)

	result := mustDecode(t, d, message(0, 1, v4Template(), template, data, flows), exporterA)
	if got := rates(result.Flows); !slices.Equal(got, []float64{10}) {
		t.Fatalf("got rates %v, want [10]", got)
	}

	result = mustDecode(t, d, message(2, 1, unusable, flows), exporterA)
	if got := rates(result.Flows); !slices.Equal(got, []float64{0}) {
		t.Errorf("got rates %v after an announcement with no rate, want [0]", got)
	}
}

func TestSamplingRateExpires(t *testing.T) {
	d := NewDecoder(10 * time.Minute)
	clock := time.Unix(testExportTime, 0)
	d.now = func() time.Time { return clock }
	template, data := streamSampling(1, 9)
	flows := set(256, oneFlow)

	mustDecode(t, d, message(0, 1, v4Template(), template, data), exporterA)

	// The templates are refreshed along the way; the rate is not.
	clock = clock.Add(9 * time.Minute)
	result := mustDecode(t, d, message(1, 1, v4Template(), template, flows), exporterA)
	if got := rates(result.Flows); !slices.Equal(got, []float64{10}) {
		t.Fatalf("got rates %v after nine minutes, want [10]", got)
	}

	clock = clock.Add(2 * time.Minute)
	result = mustDecode(t, d, message(2, 1, flows), exporterA)
	if got := rates(result.Flows); !slices.Equal(got, []float64{0}) {
		t.Fatalf("got rates %v after eleven minutes, want [0]", got)
	}

	// Announcing it again brings it back.
	result = mustDecode(t, d, message(3, 1, data, flows), exporterA)
	if got := rates(result.Flows); !slices.Equal(got, []float64{10}) {
		t.Errorf("got rates %v after a new announcement, want [10]", got)
	}
}

func TestSweepForgetsExpiredSamplingRates(t *testing.T) {
	d := NewDecoder(10 * time.Minute)
	clock := time.Unix(testExportTime, 0)
	d.now = func() time.Time { return clock }
	template, data := streamSampling(1, 9)

	mustDecode(t, d, message(0, 1, v4Template(), template, data), exporterA)
	st := d.streams[streamKey{exporter: exporterA, domain: 1}]
	if len(st.samplers) != 1 {
		t.Fatalf("got %d sampling rates remembered, want 1", len(st.samplers))
	}

	clock = clock.Add(6 * time.Minute)
	mustDecode(t, d, message(1, 1, v4Template()), exporterA)
	clock = clock.Add(6 * time.Minute)
	d.Sweep()

	if len(st.samplers) != 0 {
		t.Errorf("got %d sampling rates after the sweep, want none", len(st.samplers))
	}
	if d.Templates() != 1 {
		t.Errorf("got %d templates after the sweep, want the refreshed one", d.Templates())
	}
}

func TestLimitOnSamplingRates(t *testing.T) {
	d := NewDecoder(0)
	template := set(optionsTemplateSetID, optionsTemplateRecord(300, 1,
		Field{ID: ieSelectorID, Length: 4},
		Field{ID: ieSamplingInterval, Length: 4},
	))
	selector := func(id uint64) []byte { return set(300, join(octets(4, id), octets(4, 100))) }

	mustDecode(t, d, message(0, 1, template), exporterA)
	for id := uint64(0); id < maxSamplersPerStream; id++ {
		mustDecode(t, d, message(uint32(id), 1, selector(id)), exporterA)
	}

	_, err := d.Decode(message(0, 1, selector(5000)), exporterA)
	if err == nil || !strings.Contains(err.Error(), "too many sampling rates") {
		t.Errorf("got %v, want the limit on sampling rates", err)
	}
	// A selector that is already known can still be announced again.
	mustDecode(t, d, message(0, 1, selector(7)), exporterA)
}
