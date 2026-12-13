package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ipfixMessage builds a message that defines template 256 (source and destination IPv4
// address, protocol, byte count) and carries two records that use it.
func ipfixMessage() []byte {
	template := []byte{
		0, 2, 0, 24, // template set, 24 bytes
		1, 0, 0, 4, // template 256, four fields
		0, 8, 0, 4, // sourceIPv4Address
		0, 12, 0, 4, // destinationIPv4Address
		0, 4, 0, 1, // protocolIdentifier
		0, 1, 0, 4, // octetDeltaCount in four octets
	}
	data := []byte{
		1, 0, 0, 30, // data set 256, 30 bytes
		10, 0, 0, 1, 10, 0, 0, 2, 6, 0, 0, 5, 220, // 1500 bytes of TCP
		10, 0, 0, 3, 10, 0, 0, 4, 17, 0, 0, 0, 120, // 120 bytes of UDP
	}

	return withHeader(0, template, data)
}

// sampledMessage builds the message that follows ipfixMessage: the exporter announces
// that it counts one packet in 100, in an options record with samplingPacketInterval and
// samplingPacketSpace, and sends one more record of template 256.
func sampledMessage() []byte {
	optionsTemplate := []byte{
		0, 3, 0, 22, // options template set, 22 bytes
		1, 1, 0, 3, // template 257, three fields
		0, 1, // one of them is the scope
		0, 149, 0, 4, // observationDomainId, the scope
		1, 49, 0, 4, // samplingPacketInterval
		1, 50, 0, 4, // samplingPacketSpace
	}
	options := []byte{
		1, 1, 0, 16, // data set 257, 16 bytes
		0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 99, // one packet counted, 99 skipped
	}
	data := []byte{
		1, 0, 0, 17, // data set 256, 17 bytes
		10, 0, 0, 5, 10, 0, 0, 6, 6, 0, 0, 5, 220, // 1500 bytes of TCP
	}
	// Two data records went out before this message.
	return withHeader(2, optionsTemplate, options, data)
}

// withHeader puts a message header in front of the sets.
func withHeader(sequence uint32, sets ...[]byte) []byte {
	msg := make([]byte, 16)
	binary.BigEndian.PutUint16(msg[0:2], 10)
	binary.BigEndian.PutUint32(msg[4:8], 1_700_000_000)
	binary.BigEndian.PutUint32(msg[8:12], sequence)
	for _, set := range sets {
		msg = append(msg, set...)
	}
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	return msg
}

// scrape returns the value of the first metric line that starts with prefix.
func scrape(t *testing.T, url, prefix string) (string, bool) {
	t.Helper()

	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("scraping the metrics failed: %v", err)
	}
	defer resp.Body.Close()

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		if line := scanner.Text(); strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix)), true
		}
	}
	return "", false
}

// TestCollectorEndToEnd starts the collector on loopback and sends it two IPFIX messages
// over UDP: two flows, then the announcement of a sampling rate and one more flow. It
// reads the result from /metrics and from the flow file.
func TestCollectorEndToEnd(t *testing.T) {
	flowsPath := filepath.Join(t.TempDir(), "flows.jsonl")
	cfg := config{listen: "127.0.0.1:0", metricsListen: "127.0.0.1:0", flows: flowsPath}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type addrs struct{ ipfix, metrics net.Addr }
	ready := make(chan addrs, 1)
	done := make(chan error, 1)
	go func() {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		done <- run(ctx, logger, cfg, func(ipfixAddr, metricsAddr net.Addr) {
			ready <- addrs{ipfixAddr, metricsAddr}
		})
	}()

	var bound addrs
	select {
	case bound = <-ready:
	case err := <-done:
		t.Fatalf("the collector stopped before it was ready: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the collector did not start")
	}

	conn, err := net.Dial("udp", bound.ipfix.String())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer conn.Close()
	for _, msg := range [][]byte{ipfixMessage(), sampledMessage()} {
		if _, err := conn.Write(msg); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}

	// The first two flows arrived before any sampling rate, so their estimate is what
	// they report. The third one reports 1500 bytes and stands for 150000.
	metricsURL := fmt.Sprintf("http://%s/metrics", bound.metrics)
	want := map[string]string{
		`ipfix_flow_records_total{exporter="127.0.0.1"}`:                        "3",
		`ipfix_templates_received_total{exporter="127.0.0.1"}`:                  "2",
		`ipfix_options_records_total{exporter="127.0.0.1"}`:                     "1",
		`ipfix_flow_bytes_total{exporter="127.0.0.1",protocol="tcp"}`:           "3000",
		`ipfix_flow_bytes_total{exporter="127.0.0.1",protocol="udp"}`:           "120",
		`ipfix_flow_estimated_bytes_total{exporter="127.0.0.1",protocol="tcp"}`: "151500",
		`ipfix_flow_estimated_bytes_total{exporter="127.0.0.1",protocol="udp"}`: "120",
		`ipfix_flow_records_without_sampling_rate_total{exporter="127.0.0.1"}`:  "2",
		`ipfix_sampling_rate{exporter="127.0.0.1"}`:                             "100",
		`ipfix_records_lost_total{exporter="127.0.0.1"}`:                        "0",
		`ipfix_sequence_resets_total{exporter="127.0.0.1"}`:                     "0",
		`ipfix_parse_errors_total`:                                              "0",
		`ipfix_templates_known`:                                                 "2",
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		value, found := scrape(t, metricsURL, `ipfix_flow_records_total{exporter="127.0.0.1"}`)
		if found && value == "3" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the flow counter never reached 3 (found=%v, value=%q)", found, value)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for prefix, value := range want {
		if got, found := scrape(t, metricsURL, prefix); !found || got != value {
			t.Errorf("%s: got %q (found=%v), want %q", prefix, got, found, value)
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the collector returned an error on shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the collector did not stop")
	}

	content, err := os.ReadFile(flowsPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d flow lines, want 3: %q", len(lines), content)
	}
	type flowLine struct {
		SrcAddr      string  `json:"src_addr"`
		DstAddr      string  `json:"dst_addr"`
		Protocol     int     `json:"protocol"`
		Bytes        int     `json:"bytes"`
		SamplingRate float64 `json:"sampling_rate"`
	}
	var first, third flowLine
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("the first flow line is not JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[2]), &third); err != nil {
		t.Fatalf("the third flow line is not JSON: %v", err)
	}
	if want := (flowLine{"10.0.0.1", "10.0.0.2", 6, 1500, 0}); first != want {
		t.Errorf("got %+v, want %+v", first, want)
	}
	// The flow keeps the bytes the exporter reported and says how they were sampled.
	if want := (flowLine{"10.0.0.5", "10.0.0.6", 6, 1500, 100}); third != want {
		t.Errorf("got %+v, want %+v", third, want)
	}
}
