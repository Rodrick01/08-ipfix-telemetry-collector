package ipfix

import (
	"encoding/json"
	"testing"
	"time"
)

// The tests below use an exporter that started one minute before the export time of the
// test messages.
var testSystemInit = time.Unix(testExportTime, 0).Add(-time.Minute)

// uptimeFields is a flow template with the start and end given as uptime and a byte
// count. One record takes 12 bytes.
var uptimeFields = []Field{
	{ID: ieFlowStartSysUpTime, Length: 4},
	{ID: ieFlowEndSysUpTime, Length: 4},
	{ID: ieOctetDeltaCount, Length: 4},
}

func uptimeRecord(start, end time.Duration) []byte {
	return join(octets(4, uint64(start.Milliseconds())), octets(4, uint64(end.Milliseconds())), octets(4, 1500))
}

// systemInitOptions builds the sets that say when the exporter started: an options
// template scoped by meteringProcessId and one record of it.
func systemInitOptions(started time.Time) (template, data []byte) {
	template = set(optionsTemplateSetID, optionsTemplateRecord(300, 1,
		Field{ID: 143, Length: 4}, // meteringProcessId, the scope
		Field{ID: ieSystemInitTimeMilliseconds, Length: 8},
	))
	data = set(300, join(octets(4, 4242), octets(8, uint64(started.UnixMilli()))))
	return template, data
}

func TestTimesGivenAsUptime(t *testing.T) {
	d := NewDecoder(0)
	template, data := systemInitOptions(testSystemInit)
	flows := set(256, uptimeRecord(184*time.Millisecond, 5*time.Second))

	// The flow ahead of the options record cannot be dated yet.
	result := mustDecode(t, d, message(0, 1, set(templateSetID, templateRecord(256, uptimeFields...)), flows, template, data, flows), exporterA)
	if len(result.Flows) != 2 {
		t.Fatalf("got %d flows, want 2", len(result.Flows))
	}
	if first := result.Flows[0]; !first.Start.IsZero() || !first.End.IsZero() {
		t.Errorf("got start %s and end %s before the exporter said when it started", first.Start, first.End)
	}

	second := result.Flows[1]
	if want := testSystemInit.Add(184 * time.Millisecond); !second.Start.Equal(want) {
		t.Errorf("got start %s, want %s", second.Start, want)
	}
	if want := testSystemInit.Add(5 * time.Second); !second.End.Equal(want) {
		t.Errorf("got end %s, want %s", second.End, want)
	}

	// Later messages, and only those of the same exporter, are dated too.
	result = mustDecode(t, d, message(3, 1, flows), exporterA)
	if flow := result.Flows[0]; !flow.End.Equal(testSystemInit.Add(5 * time.Second)) {
		t.Errorf("got end %s in the next message", flow.End)
	}
	result = mustDecode(t, d, message(0, 1, set(templateSetID, templateRecord(256, uptimeFields...)), flows), exporterB)
	if flow := result.Flows[0]; !flow.Start.IsZero() || !flow.End.IsZero() {
		t.Errorf("got start %s and end %s for another exporter", flow.Start, flow.End)
	}
}

func TestSystemInitInTheFlowRecord(t *testing.T) {
	d := NewDecoder(0)

	template := set(templateSetID, templateRecord(256,
		Field{ID: ieSystemInitTimeMilliseconds, Length: 8},
		Field{ID: ieFlowStartSysUpTime, Length: 4},
		Field{ID: ieFlowEndSysUpTime, Length: 4},
		// A date given as such is kept, whatever the uptime says.
		Field{ID: ieFlowEndMilliseconds, Length: 8},
	))
	ended := testSystemInit.Add(30 * time.Second)
	record := join(octets(8, uint64(testSystemInit.UnixMilli())), octets(4, 2000), octets(4, 9000), octets(8, uint64(ended.UnixMilli())))

	result := mustDecode(t, d, message(0, 1, template, set(256, record)), exporterA)

	flow := result.Flows[0]
	if want := testSystemInit.Add(2 * time.Second); !flow.Start.Equal(want) {
		t.Errorf("got start %s, want %s", flow.Start, want)
	}
	if !flow.End.Equal(ended) {
		t.Errorf("got end %s, want the date the record gave, %s", flow.End, ended)
	}
}

// TestUptimeThatStartedAgain is an exporter that has been up for sixty days: its uptime
// counter, which runs for a little under fifty, has started again once.
func TestUptimeThatStartedAgain(t *testing.T) {
	d := NewDecoder(0)
	exportTime := time.Unix(testExportTime, 0)
	started := exportTime.Add(-60 * 24 * time.Hour)
	template, data := systemInitOptions(started)

	// The flow ran from ten to two seconds before the message was sent.
	sinceStart := func(ago time.Duration) time.Duration { return (exportTime.Add(-ago).Sub(started)) % uptimeWrap }
	flows := set(256, uptimeRecord(sinceStart(10*time.Second), sinceStart(2*time.Second)))

	result := mustDecode(t, d, message(0, 1, set(templateSetID, templateRecord(256, uptimeFields...)), template, data, flows), exporterA)

	flow := result.Flows[0]
	if want := exportTime.Add(-10 * time.Second); !flow.Start.Equal(want) {
		t.Errorf("got start %s, want %s", flow.Start, want)
	}
	if want := exportTime.Add(-2 * time.Second); !flow.End.Equal(want) {
		t.Errorf("got end %s, want %s", flow.End, want)
	}
}

func TestSystemInitThatSaysNothing(t *testing.T) {
	tests := []struct {
		name    string
		started uint64
	}{
		{"zero", 0},
		{"past the year 9999", lastMillisecond + 1},
		// The start is a date, but the flow would end after the last one JSON can carry.
		{"the last millisecond of 9999", lastMillisecond},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := NewDecoder(0)
			template, _ := systemInitOptions(testSystemInit)
			data := set(300, join(octets(4, 4242), octets(8, tt.started)))
			flows := set(256, uptimeRecord(time.Second, 5*time.Second))

			result := mustDecode(t, d, message(0, 1, set(templateSetID, templateRecord(256, uptimeFields...)), template, data, flows), exporterA)

			if flow := result.Flows[0]; !flow.Start.IsZero() || !flow.End.IsZero() {
				t.Errorf("got start %s and end %s, want none", flow.Start, flow.End)
			}
			if _, err := json.Marshal(result.Flows); err != nil {
				t.Errorf("the flows cannot be written as JSON: %v", err)
			}
		})
	}
}

func TestSystemInitExpires(t *testing.T) {
	d := NewDecoder(10 * time.Minute)
	clock := time.Unix(testExportTime, 0)
	d.now = func() time.Time { return clock }
	template, data := systemInitOptions(testSystemInit)
	flowTemplate := set(templateSetID, templateRecord(256, uptimeFields...))
	flows := set(256, uptimeRecord(time.Second, 5*time.Second))

	mustDecode(t, d, message(0, 1, flowTemplate, template, data), exporterA)

	// The templates are refreshed along the way; the options record is not sent again.
	clock = clock.Add(9 * time.Minute)
	result := mustDecode(t, d, message(1, 1, flowTemplate, template, flows), exporterA)
	if result.Flows[0].Start.IsZero() {
		t.Fatal("the flow should still be dated after nine minutes")
	}

	clock = clock.Add(2 * time.Minute)
	result = mustDecode(t, d, message(2, 1, flows), exporterA)
	if flow := result.Flows[0]; !flow.Start.IsZero() || !flow.End.IsZero() {
		t.Errorf("got start %s and end %s after eleven minutes, want none", flow.Start, flow.End)
	}

	// Sweep forgets it as well.
	mustDecode(t, d, message(3, 1, data), exporterA)
	clock = clock.Add(11 * time.Minute)
	mustDecode(t, d, message(4, 1, flowTemplate), exporterA)
	d.Sweep()
	if st := d.streams[streamKey{exporter: exporterA, domain: 1}]; st == nil || !st.systemInit.IsZero() {
		t.Errorf("the start of the exporter should be forgotten after the sweep: %+v", st)
	}
}
