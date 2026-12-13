package ipfix

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func mustDecode(t *testing.T, d *Decoder, payload []byte, exporter netip.AddrPort) Result {
	t.Helper()

	result, err := d.Decode(payload, exporter)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return result
}

func TestDecodeFlows(t *testing.T) {
	d := NewDecoder(0)

	payload := message(0, 7,
		v4Template(),
		set(256,
			v4Record("10.0.0.1", "10.0.0.2", 51000, 443, 6, 1500, 3),
			v4Record("10.0.0.3", "10.0.0.4", 53, 5353, 17, 120, 1),
		),
	)
	result := mustDecode(t, d, payload, exporterA)

	if result.Templates != 1 || len(result.Flows) != 2 || result.DroppedDataSets != 0 {
		t.Fatalf("got %d templates, %d flows and %d dropped sets", result.Templates, len(result.Flows), result.DroppedDataSets)
	}
	if !result.KnownExporter {
		t.Error("an exporter that sent a template should be known")
	}

	want := Flow{
		Exporter:          netip.MustParseAddr("192.0.2.1"),
		ObservationDomain: 7,
		ExportTime:        time.Unix(testExportTime, 0).UTC(),
		SrcAddr:           netip.MustParseAddr("10.0.0.1"),
		DstAddr:           netip.MustParseAddr("10.0.0.2"),
		SrcPort:           51000,
		DstPort:           443,
		Protocol:          6,
		Bytes:             1500,
		Packets:           3,
	}
	if result.Flows[0] != want {
		t.Errorf("got  %+v\nwant %+v", result.Flows[0], want)
	}
	if second := result.Flows[1]; second.Protocol != 17 || second.Bytes != 120 || second.DstPort != 5353 {
		t.Errorf("the second record was not decoded: %+v", second)
	}
}

func TestTemplateIsRememberedAcrossMessages(t *testing.T) {
	d := NewDecoder(0)

	mustDecode(t, d, message(0, 1, v4Template()), exporterA)
	result := mustDecode(t, d, message(0, 1, set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))), exporterA)

	if len(result.Flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(result.Flows))
	}
	if d.Templates() != 1 {
		t.Errorf("got %d templates known, want 1", d.Templates())
	}
}

func TestDataSetWithoutTemplateIsDropped(t *testing.T) {
	d := NewDecoder(0)

	result := mustDecode(t, d, message(0, 1, set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))), exporterA)

	if result.DroppedDataSets != 1 || len(result.Flows) != 0 {
		t.Errorf("got %d dropped sets and %d flows, want 1 and 0", result.DroppedDataSets, len(result.Flows))
	}
	if result.KnownExporter {
		t.Error("an exporter that sent no template should not be known")
	}
}

func TestTemplatesAreScopedToExporterAndDomain(t *testing.T) {
	d := NewDecoder(0)
	data := set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))

	mustDecode(t, d, message(0, 1, v4Template()), exporterA)

	if result := mustDecode(t, d, message(0, 1, data), exporterB); result.DroppedDataSets != 1 {
		t.Error("another exporter should not share the template")
	}
	if result := mustDecode(t, d, message(0, 2, data), exporterA); result.DroppedDataSets != 1 {
		t.Error("another observation domain should not share the template")
	}
	if result := mustDecode(t, d, message(0, 1, data), exporterA); len(result.Flows) != 1 {
		t.Error("the exporter and domain that sent the template should decode the data")
	}
}

func TestVariableLengthAndEnterpriseFieldsAreSkipped(t *testing.T) {
	d := NewDecoder(0)

	template := set(templateSetID, templateRecord(300,
		Field{ID: 82, Length: variableLength},    // interfaceName, short form
		Field{ID: 83, Length: variableLength},    // interfaceDescription, long form
		Field{ID: 100, Length: 4, Enterprise: 9}, // an element of a private enterprise
		Field{ID: ieOctetDeltaCount, Length: 4},  // sent in four octets instead of eight
		Field{ID: ieProtocolIdentifier, Length: 1},
	))

	long := strings.Repeat("x", 300)
	var record []byte
	record = append(record, 4)
	record = append(record, "eth0"...)
	record = append(record, 255)
	record = binary.BigEndian.AppendUint16(record, uint16(len(long)))
	record = append(record, long...)
	record = append(record, 0xde, 0xad, 0xbe, 0xef)
	record = binary.BigEndian.AppendUint32(record, 9000)
	record = append(record, 17)

	result := mustDecode(t, d, message(0, 1, template, set(300, record, record)), exporterA)

	if len(result.Flows) != 2 {
		t.Fatalf("got %d flows, want 2", len(result.Flows))
	}
	for _, flow := range result.Flows {
		if flow.Bytes != 9000 || flow.Protocol != 17 {
			t.Errorf("got bytes=%d protocol=%d, want 9000 and 17", flow.Bytes, flow.Protocol)
		}
	}
}

func TestDecodeIPv6AndTimestamps(t *testing.T) {
	d := NewDecoder(0)

	template := set(templateSetID, templateRecord(400,
		Field{ID: ieSourceIPv6Address, Length: 16},
		Field{ID: ieDestinationIPv6Address, Length: 16},
		Field{ID: ieFlowStartMilliseconds, Length: 8},
		Field{ID: ieFlowEndSeconds, Length: 4},
		Field{ID: ieBGPSourceASNumber, Length: 4},
		Field{ID: ieIngressInterface, Length: 2},
	))

	var record []byte
	record = append(record, netip.MustParseAddr("2001:db8::1").AsSlice()...)
	record = append(record, netip.MustParseAddr("2001:db8::2").AsSlice()...)
	record = binary.BigEndian.AppendUint64(record, 1_700_000_000_500)
	record = binary.BigEndian.AppendUint32(record, 1_700_000_060)
	record = binary.BigEndian.AppendUint32(record, 64512)
	record = binary.BigEndian.AppendUint16(record, 12)

	result := mustDecode(t, d, message(0, 1, template, set(400, record)), exporterA)
	if len(result.Flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(result.Flows))
	}

	flow := result.Flows[0]
	if flow.SrcAddr != netip.MustParseAddr("2001:db8::1") || flow.DstAddr != netip.MustParseAddr("2001:db8::2") {
		t.Errorf("got addresses %s and %s", flow.SrcAddr, flow.DstAddr)
	}
	if !flow.Start.Equal(time.UnixMilli(1_700_000_000_500)) || !flow.End.Equal(time.Unix(1_700_000_060, 0)) {
		t.Errorf("got start %s and end %s", flow.Start, flow.End)
	}
	if flow.SrcAS != 64512 || flow.InInterface != 12 {
		t.Errorf("got AS %d and interface %d", flow.SrcAS, flow.InInterface)
	}
}

// TestTimesNoCalendarHoldsAreLeftOut sends times far past the year 9999. Such a flow
// could not be written as JSON, so the times are dropped and the rest of it is kept.
func TestTimesNoCalendarHoldsAreLeftOut(t *testing.T) {
	d := NewDecoder(0)

	template := set(templateSetID, templateRecord(400,
		Field{ID: ieFlowStartMilliseconds, Length: 8},
		Field{ID: ieFlowEndMilliseconds, Length: 8},
		Field{ID: ieOctetDeltaCount, Length: 4},
	))
	seconds := set(templateSetID, templateRecord(401,
		Field{ID: ieFlowStartSeconds, Length: 8}, // wider than the element is
		Field{ID: ieFlowEndSeconds, Length: 4},
		Field{ID: ieOctetDeltaCount, Length: 4},
	))

	result := mustDecode(t, d, message(0, 1, template, seconds,
		set(400, join(octets(8, 1<<62), octets(8, 1_700_000_000_500), octets(4, 1500))),
		set(401, join(octets(8, 1<<40), octets(4, 1_700_000_060), octets(4, 120))),
	), exporterA)
	if len(result.Flows) != 2 {
		t.Fatalf("got %d flows, want 2", len(result.Flows))
	}

	first, second := result.Flows[0], result.Flows[1]
	if !first.Start.IsZero() || !first.End.Equal(time.UnixMilli(1_700_000_000_500)) || first.Bytes != 1500 {
		t.Errorf("got start %s, end %s and %d bytes", first.Start, first.End, first.Bytes)
	}
	if !second.Start.IsZero() || !second.End.Equal(time.Unix(1_700_000_060, 0)) || second.Bytes != 120 {
		t.Errorf("got start %s, end %s and %d bytes", second.Start, second.End, second.Bytes)
	}
	if _, err := json.Marshal(result.Flows); err != nil {
		t.Errorf("the flows cannot be written as JSON: %v", err)
	}
}

func TestPaddingIsIgnored(t *testing.T) {
	d := NewDecoder(0)

	payload := message(0, 1,
		pad(v4Template(), 2),
		pad(set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1)), 3),
	)
	result := mustDecode(t, d, payload, exporterA)

	if result.Templates != 1 || len(result.Flows) != 1 {
		t.Errorf("got %d templates and %d flows, want 1 and 1", result.Templates, len(result.Flows))
	}
}

func TestTemplateWithdrawal(t *testing.T) {
	d := NewDecoder(0)
	data := set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))

	mustDecode(t, d, message(0, 1, v4Template(), set(templateSetID, templateRecord(257, v4Fields...))), exporterA)
	if d.Templates() != 2 {
		t.Fatalf("got %d templates, want 2", d.Templates())
	}

	// Withdraw template 256 alone.
	mustDecode(t, d, message(0, 1, set(templateSetID, templateRecord(256))), exporterA)
	if d.Templates() != 1 {
		t.Errorf("got %d templates after the withdrawal, want 1", d.Templates())
	}
	if result := mustDecode(t, d, message(0, 1, data), exporterA); result.DroppedDataSets != 1 {
		t.Error("data for a withdrawn template should be dropped")
	}

	// Withdraw every data template: the record carries the set ID.
	mustDecode(t, d, message(0, 1, set(templateSetID, templateRecord(templateSetID))), exporterA)
	if d.Templates() != 0 {
		t.Errorf("got %d templates after withdrawing all, want 0", d.Templates())
	}
}

// TestOptionsRecordsAreCounted sends options records that say nothing about sampling:
// they are counted and nothing else is taken from them.
func TestOptionsRecordsAreCounted(t *testing.T) {
	d := NewDecoder(0)

	template := set(optionsTemplateSetID, optionsTemplateRecord(500, 1,
		Field{ID: 149, Length: 4}, // observationDomainId, the scope
		Field{ID: 41, Length: 8},  // exportedMessageTotalCount
	))
	record := make([]byte, 12)

	result := mustDecode(t, d, message(0, 1, template, set(500, record, record, record)), exporterA)

	if result.OptionsRecords != 3 || len(result.Flows) != 0 {
		t.Errorf("got %d options records and %d flows, want 3 and 0", result.OptionsRecords, len(result.Flows))
	}
}

func TestSequenceTracking(t *testing.T) {
	d := NewDecoder(0)
	one := set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))
	two := set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1), v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))

	// The first message only sets the reference: nothing can be missing before it.
	if result := mustDecode(t, d, message(100, 1, v4Template(), two), exporterA); result.LostRecords != 0 {
		t.Errorf("got %d lost records on the first message", result.LostRecords)
	}
	// Two records were sent, so the next message starts at 102.
	if result := mustDecode(t, d, message(102, 1, one), exporterA); result.LostRecords != 0 || result.SequenceReset {
		t.Errorf("got %+v for a message in order", result)
	}
	// 103 was expected and 108 arrived: five records never came.
	if result := mustDecode(t, d, message(108, 1, one), exporterA); result.LostRecords != 5 {
		t.Errorf("got %d lost records, want 5", result.LostRecords)
	}
	// The exporter restarted and counts from zero again.
	if result := mustDecode(t, d, message(0, 1, one), exporterA); !result.SequenceReset || result.LostRecords != 0 {
		t.Errorf("got %+v for a sequence that went backwards", result)
	}
	if result := mustDecode(t, d, message(1, 1, one), exporterA); result.LostRecords != 0 || result.SequenceReset {
		t.Errorf("got %+v after the reset", result)
	}
}

func TestSequenceIsNotJudgedAfterAnUncountableMessage(t *testing.T) {
	d := NewDecoder(0)
	one := set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))

	mustDecode(t, d, message(0, 1, v4Template(), one), exporterA)
	// A data set without a template hides how many records it carried.
	mustDecode(t, d, message(1, 1, set(999, make([]byte, 40))), exporterA)

	if result := mustDecode(t, d, message(50, 1, one), exporterA); result.LostRecords != 0 {
		t.Errorf("got %d lost records, want none: the count was unknown", result.LostRecords)
	}
	if result := mustDecode(t, d, message(51, 1, one), exporterA); result.LostRecords != 0 {
		t.Errorf("got %d lost records once back in step", result.LostRecords)
	}
}

// flowSet builds a data set of template 256 with the given number of records.
func flowSet(records int) []byte {
	parts := make([][]byte, records)
	for i := range parts {
		parts[i] = oneFlow
	}
	return set(256, parts...)
}

// TestSequenceNumbersCountedLikeSoftflowd replays the sequence numbers softflowd 1.1.1
// sent in CI: each one counts the flow records sent so far with the ones of its own
// message included, and the options record of the first message is not counted.
func TestSequenceNumbersCountedLikeSoftflowd(t *testing.T) {
	d := NewDecoder(0)
	template, data := streamSampling(1, 9)

	messages := []struct {
		sequence uint32
		payload  []byte
	}{
		{22, message(22, 0, v4Template(), template, data, flowSet(22))},
		{54, message(54, 0, flowSet(32))},
		{86, message(86, 0, flowSet(32))},
		{111, message(111, 0, flowSet(25))},
		{121, message(121, 0, flowSet(10))},
	}
	for _, m := range messages {
		result := mustDecode(t, d, m.payload, exporterA)
		if result.LostRecords != 0 || result.SequenceReset {
			t.Errorf("message %d: got %d lost records and reset=%v, want a message in step", m.sequence, result.LostRecords, result.SequenceReset)
		}
	}

	// 131 would follow with ten records: 171 means that forty never came.
	if result := mustDecode(t, d, message(171, 0, flowSet(10)), exporterA); result.LostRecords != 40 || result.SequenceReset {
		t.Errorf("got %d lost records and reset=%v, want 40 lost", result.LostRecords, result.SequenceReset)
	}
	// A message that is only a template refresh carries no record and repeats the number.
	if result := mustDecode(t, d, message(171, 0, v4Template()), exporterA); result.LostRecords != 0 || result.SequenceReset {
		t.Errorf("got %+v for a message without records", result)
	}
	// The count started again.
	if result := mustDecode(t, d, message(5, 0, flowSet(5)), exporterA); !result.SequenceReset || result.LostRecords != 0 {
		t.Errorf("got %d lost records and reset=%v, want a reset", result.LostRecords, result.SequenceReset)
	}
	if result := mustDecode(t, d, message(8, 0, flowSet(3)), exporterA); result.LostRecords != 0 || result.SequenceReset {
		t.Errorf("got %+v after the reset", result)
	}
}

// sequenceStep is one message of a sequence test: its sequence number, the flow records
// it carries and the lost records the decoder should report for it.
type sequenceStep struct {
	name     string
	sequence uint32
	records  int
	lost     uint64
}

// runSequence sends the steps as messages of one exporter. The first one carries the
// template.
func runSequence(t *testing.T, steps []sequenceStep) {
	t.Helper()

	d := NewDecoder(0)
	for i, step := range steps {
		sets := [][]byte{flowSet(step.records)}
		if i == 0 {
			sets = [][]byte{v4Template(), flowSet(step.records)}
		}
		result := mustDecode(t, d, message(step.sequence, 1, sets...), exporterA)
		if result.LostRecords != step.lost || result.SequenceReset {
			t.Errorf("%s (sequence %d): got %d lost records and reset=%v, want %d lost",
				step.name, step.sequence, result.LostRecords, result.SequenceReset, step.lost)
		}
	}
}

// TestSequenceLossThatLooksLikeTheOtherNumbering has an exporter that follows RFC 7011
// lose three records just before a message with three records more than the last one:
// the number softflowd would send with nothing lost. The decoder already knows how this
// exporter counts, so it reports the loss.
func TestSequenceLossThatLooksLikeTheOtherNumbering(t *testing.T) {
	runSequence(t, []sequenceStep{
		{"the first message is the reference", 100, 2, 0},
		{"the count before the message, as in RFC 7011", 102, 5, 0},
		{"in step", 107, 1, 0},
		{"three records missing", 111, 4, 3},
		{"in step", 115, 2, 0},
		{"in step", 117, 6, 0},
		{"one record missing", 124, 2, 1},
	})
}

// TestSequenceNumberingDecidedWrong starts with the same coincidence, before the decoder
// knows how the exporter counts: the first message that tells the two ways apart comes
// after a loss and fits the wrong one. The loss is missed and the next message is
// measured the wrong way. The one after that corrects the decision.
func TestSequenceNumberingDecidedWrong(t *testing.T) {
	runSequence(t, []sequenceStep{
		{"the first message is the reference", 100, 2, 0},
		// A message with sequence number 102 and three records never arrives.
		{"taken for softflowd with nothing lost", 105, 5, 0},
		{"in step by RFC 7011, measured the other way", 110, 1, 4},
		{"the decision is corrected", 111, 3, 0},
		{"in step", 114, 2, 0},
		{"five records missing", 121, 4, 5},
	})
}

func TestTemplatesExpire(t *testing.T) {
	d := NewDecoder(10 * time.Minute)
	clock := time.Unix(testExportTime, 0)
	d.now = func() time.Time { return clock }
	data := set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))

	mustDecode(t, d, message(0, 1, v4Template()), exporterA)

	clock = clock.Add(9 * time.Minute)
	if result := mustDecode(t, d, message(0, 1, data), exporterA); len(result.Flows) != 1 {
		t.Fatal("the template should still be valid after nine minutes")
	}

	// A refresh restarts the lifetime.
	mustDecode(t, d, message(1, 1, v4Template()), exporterA)
	clock = clock.Add(9 * time.Minute)
	if result := mustDecode(t, d, message(1, 1, data), exporterA); len(result.Flows) != 1 {
		t.Fatal("a refreshed template should still be valid")
	}

	clock = clock.Add(2 * time.Minute)
	if result := mustDecode(t, d, message(2, 1, data), exporterA); result.DroppedDataSets != 1 {
		t.Error("the template should have expired")
	}
}

func TestSweepForgetsExpiredTemplatesAndIdleExporters(t *testing.T) {
	d := NewDecoder(10 * time.Minute)
	clock := time.Unix(testExportTime, 0)
	d.now = func() time.Time { return clock }

	mustDecode(t, d, message(0, 1, v4Template()), exporterA)
	mustDecode(t, d, message(0, 1, v4Template()), exporterB)

	clock = clock.Add(6 * time.Minute)
	mustDecode(t, d, message(0, 1, v4Template()), exporterB)

	clock = clock.Add(6 * time.Minute)
	d.Sweep()

	if d.Templates() != 1 {
		t.Errorf("got %d templates, want only the refreshed one", d.Templates())
	}
	if len(d.streams) != 1 {
		t.Errorf("got %d exporters, want the idle one gone", len(d.streams))
	}
}

func TestMalformedMessages(t *testing.T) {
	badLength := message(0, 1)
	binary.BigEndian.PutUint16(badLength[2:4], 200)

	version9 := message(0, 1)
	binary.BigEndian.PutUint16(version9[0:2], 9)

	shortSet := message(0, 1, []byte{1, 0, 0, 2})
	overrunSet := message(0, 1, []byte{1, 0, 0, 64})

	cutTemplate := set(templateSetID, templateRecord(256, v4Fields...))
	cutTemplate = cutTemplate[:len(cutTemplate)-3]
	binary.BigEndian.PutUint16(cutTemplate[2:4], uint16(len(cutTemplate)))

	cutVariable := []byte{10, 'a', 'b'} // claims ten octets, carries two

	tests := []struct {
		name    string
		payload []byte
		want    string
	}{
		{"too short", []byte{0, 10, 0, 4}, "too short"},
		{"NetFlow v9", version9, "unsupported version"},
		{"length past the datagram", badLength, "does not fit"},
		{"set length below the header", shortSet, "has length 2"},
		{"set past the message", overrunSet, "has length 64"},
		{"reserved set ID", message(0, 1, set(5)), "reserved set ID 5"},
		{"template ID below 256", message(0, 1, set(templateSetID, templateRecord(100, v4Fields...))), "invalid template ID 100"},
		{"template cut short", message(0, 1, cutTemplate), "cut short"},
		{"template with no length", message(0, 1, set(templateSetID, templateRecord(256, Field{ID: 1, Length: 0}))), "no length"},
		{"options template without scope", message(0, 1, set(optionsTemplateSetID, optionsTemplateRecord(256, 0, Field{ID: 1, Length: 4}))), "scope fields"},
		{"variable field past the set", message(0, 1,
			set(templateSetID, templateRecord(256, Field{ID: 82, Length: variableLength})),
			set(256, cutVariable)), "cut short"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewDecoder(0).Decode(tt.payload, exporterA)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want an error containing %q", err, tt.want)
			}
		})
	}
}

func TestTrailingBytesInsideTheMessage(t *testing.T) {
	payload := append(message(0, 1), 0, 0)
	binary.BigEndian.PutUint16(payload[2:4], uint16(len(payload)))

	_, err := NewDecoder(0).Decode(payload, exporterA)
	if err == nil || !strings.Contains(err.Error(), "trailing bytes") {
		t.Errorf("got %v, want an error about trailing bytes", err)
	}
}

func TestLimitsOnExportersAndTemplates(t *testing.T) {
	t.Run("templates per exporter", func(t *testing.T) {
		d := NewDecoder(0)
		for id := 0; id < maxTemplatesPerStream; id++ {
			mustDecode(t, d, message(0, 1, set(templateSetID, templateRecord(uint16(minTemplateID+id), v4Fields...))), exporterA)
		}

		_, err := d.Decode(message(0, 1, set(templateSetID, templateRecord(60000, v4Fields...))), exporterA)
		if err == nil || !strings.Contains(err.Error(), "too many templates") {
			t.Errorf("got %v, want the template limit", err)
		}
		// Refreshing a template that is already known is still allowed.
		mustDecode(t, d, message(0, 1, v4Template()), exporterA)
	})

	t.Run("exporters", func(t *testing.T) {
		d := NewDecoder(0)
		for domain := uint32(0); domain < maxStreams; domain++ {
			mustDecode(t, d, message(0, domain, v4Template()), exporterA)
		}

		_, err := d.Decode(message(0, maxStreams, v4Template()), exporterA)
		if err == nil || !strings.Contains(err.Error(), "too many exporters") {
			t.Errorf("got %v, want the exporter limit", err)
		}
	})

	t.Run("senders without templates take no room", func(t *testing.T) {
		d := NewDecoder(0)
		for domain := uint32(0); domain < 10; domain++ {
			mustDecode(t, d, message(0, domain, set(256, make([]byte, 29))), exporterA)
		}
		if len(d.streams) != 0 {
			t.Errorf("got %d exporters remembered, want none", len(d.streams))
		}
	})
}

// FuzzDecode checks that no input makes the decoder panic or read out of bounds, and
// that whatever it decodes can be written as JSON.
func FuzzDecode(f *testing.F) {
	f.Add(message(0, 1))
	f.Add(message(0, 1, v4Template(), set(256, v4Record("10.0.0.1", "10.0.0.2", 1, 2, 6, 10, 1))))
	f.Add(message(0, 1, set(templateSetID, templateRecord(300,
		Field{ID: 82, Length: variableLength}, Field{ID: 100, Length: 4, Enterprise: 9})), set(300, []byte{255, 0, 3, 'a', 'b', 'c', 1, 2, 3, 4})))
	f.Add(message(0, 1, set(optionsTemplateSetID, optionsTemplateRecord(500, 1, Field{ID: 149, Length: 4})), set(500, make([]byte, 8))))

	// Sampling announced for the stream and for a selector, and in the flow record.
	streamTemplate, streamData := streamSampling(1, 9)
	f.Add(message(0, 1, v4Template(), streamTemplate, streamData, set(256, oneFlow)))
	f.Add(message(0, 1,
		set(optionsTemplateSetID, optionsTemplateRecord(263, 1,
			Field{ID: ieSelectorID, Length: 4}, Field{ID: ieSamplingSize, Length: 1}, Field{ID: ieSamplingPopulation, Length: 1})),
		set(263, []byte{0, 0, 0, 15, 1, 10}),
		set(templateSetID, templateRecord(257, Field{ID: ieSelectorID, Length: 4}, Field{ID: ieSamplingProbability, Length: 8}, Field{ID: ieOctetDeltaCount, Length: 4})),
		set(257, join(octets(4, 15), octets(8, 0x3f847ae147ae147b), octets(4, 1500))),
	))

	// Times in seconds and in milliseconds, and counted from the start of the exporter.
	f.Add(message(0, 1,
		set(templateSetID, templateRecord(400, Field{ID: ieFlowStartMilliseconds, Length: 8}, Field{ID: ieFlowEndSeconds, Length: 4})),
		set(400, join(octets(8, 1_700_000_000_500), octets(4, 1_700_000_060))),
	))
	startTemplate, startData := systemInitOptions(testSystemInit)
	f.Add(message(0, 1, set(templateSetID, templateRecord(256, uptimeFields...)), startTemplate, startData,
		set(256, uptimeRecord(time.Second, 5*time.Second))))

	f.Fuzz(func(t *testing.T, payload []byte) {
		d := NewDecoder(0)
		// The same input twice: the second pass runs against whatever templates and
		// sampling rates the first one left behind.
		for range 2 {
			result, _ := d.Decode(payload, exporterA)
			if _, err := json.Marshal(result.Flows); err != nil {
				t.Fatalf("the flows cannot be written as JSON: %v", err)
			}
		}
	})
}

func BenchmarkDecode(b *testing.B) {
	records := make([][]byte, 20)
	for i := range records {
		records[i] = v4Record("10.0.0.1", "10.0.0.2", 51000, 443, 6, 1500, 3)
	}
	d := NewDecoder(0)
	if _, err := d.Decode(message(0, 1, v4Template()), exporterA); err != nil {
		b.Fatal(err)
	}
	payload := message(0, 1, set(256, records...))

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		if _, err := d.Decode(payload, exporterA); err != nil {
			b.Fatal(err)
		}
	}
}
