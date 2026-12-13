package sink

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rodrick01/08-ipfix-telemetry-collector/internal/ipfix"
)

func sampleFlows() []ipfix.Flow {
	return []ipfix.Flow{
		{
			Exporter:     netip.MustParseAddr("192.0.2.1"),
			ExportTime:   time.Unix(1_700_000_000, 0).UTC(),
			SrcAddr:      netip.MustParseAddr("10.0.0.1"),
			DstAddr:      netip.MustParseAddr("10.0.0.2"),
			SrcPort:      51000,
			DstPort:      443,
			Protocol:     6,
			Bytes:        1500,
			Packets:      3,
			SamplingRate: 100,
		},
		{
			Exporter: netip.MustParseAddr("192.0.2.1"),
			Protocol: 17,
			Bytes:    120,
		},
	}
}

func TestJSONLinesWritesOneObjectPerFlow(t *testing.T) {
	var buf bytes.Buffer
	out := NewJSONLines(&buf, nil)

	if err := out.Write(sampleFlows()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	scanner := bufio.NewScanner(&buf)
	var lines []map[string]any
	for scanner.Scan() {
		var line map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			t.Fatalf("line %d is not JSON: %v", len(lines)+1, err)
		}
		lines = append(lines, line)
	}

	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2", len(lines))
	}
	first := lines[0]
	if first["src_addr"] != "10.0.0.1" || first["dst_port"] != float64(443) || first["bytes"] != float64(1500) {
		t.Errorf("got %v", first)
	}
	// The counts are written as reported, with the sampling rate next to them. A flow
	// without a rate says so with a zero.
	if first["packets"] != float64(3) || first["sampling_rate"] != float64(100) {
		t.Errorf("got packets=%v and sampling_rate=%v, want 3 and 100", first["packets"], first["sampling_rate"])
	}
	if rate, ok := lines[1]["sampling_rate"]; !ok || rate != float64(0) {
		t.Errorf("got sampling_rate=%v (present=%v) for a flow without one, want 0", rate, ok)
	}
	// A flow without addresses or times leaves those fields out.
	if _, ok := lines[1]["src_addr"]; ok {
		t.Errorf("an unset address should be left out: %v", lines[1])
	}
	if _, ok := lines[1]["start"]; ok {
		t.Errorf("an unset time should be left out: %v", lines[1])
	}
}

func TestOpenAppendsToAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "flows.jsonl")

	for range 2 {
		out, err := Open(path)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := out.Write(sampleFlows()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := out.Close(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := bytes.Count(content, []byte("\n")); got != 4 {
		t.Errorf("got %d lines after two runs, want 4", got)
	}
}

func TestOpenNoneDropsTheFlows(t *testing.T) {
	for _, target := range []string{"", "none"} {
		out, err := Open(target)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := out.Write(sampleFlows()); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if err := out.Close(); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	}
}
