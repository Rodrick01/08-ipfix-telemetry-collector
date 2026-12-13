package ipfix

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"testing"
	"time"
)

// readDatagrams reads a file with one datagram per line, in hexadecimal.
func readDatagrams(t *testing.T, path string) [][]byte {
	t.Helper()

	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer file.Close()

	var datagrams [][]byte
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		datagram, err := hex.DecodeString(scanner.Text())
		if err != nil {
			t.Fatalf("line %d of %s is not hexadecimal: %v", len(datagrams)+1, path, err)
		}
		datagrams = append(datagrams, datagram)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return datagrams
}

// TestDecodeSoftflowdExport decodes the five datagrams that softflowd 1.1.1 (the Ubuntu
// package 1.1.1-1build1) sent to the collector in a CI run of scripts/softflowd_test.py
// with --sampling 10. It ran as
//
//	softflowd -d -i 7:lo -n 127.0.0.1:4739 -v 10 -s 10
//
// and watched 20 packets of UDP on each of 100 IPv4 flows and 20 IPv6 flows, followed by
// one longer IPv4 flow. It counted one packet in ten.
//
// This is the export that showed what the decoder had to learn from a real exporter:
// the sampling rate as samplingPacketInterval 1 and samplingPacketSpace 9 in an options
// record scoped by meteringProcessId, flow times as uptime with systemInitTimeMilliseconds
// in that same record, and sequence numbers that count the records of their own message.
func TestDecodeSoftflowdExport(t *testing.T) {
	datagrams := readDatagrams(t, "testdata/softflowd-1.1.1-one-in-ten.hex")
	if len(datagrams) != 5 {
		t.Fatalf("got %d datagrams, want 5", len(datagrams))
	}

	d := NewDecoder(0)
	exporter := netip.MustParseAddrPort("127.0.0.1:40381")
	var flows []Flow
	for i, datagram := range datagrams {
		result := mustDecode(t, d, datagram, exporter)
		if result.DroppedDataSets != 0 || result.LostRecords != 0 || result.SequenceReset {
			t.Errorf("datagram %d: got %d dropped sets, %d lost records and reset=%v",
				i+1, result.DroppedDataSets, result.LostRecords, result.SequenceReset)
		}
		// The first datagram defines four flow templates and one options template, and
		// carries the options record.
		wantTemplates, wantOptions := 0, 0
		if i == 0 {
			wantTemplates, wantOptions = 5, 1
		}
		if result.Templates != wantTemplates || result.OptionsRecords != wantOptions {
			t.Errorf("datagram %d: got %d templates and %d options records, want %d and %d",
				i+1, result.Templates, result.OptionsRecords, wantTemplates, wantOptions)
		}
		flows = append(flows, result.Flows...)
	}
	if len(flows) != 121 {
		t.Fatalf("got %d flows, want 121", len(flows))
	}

	exportTime := time.Unix(1797193339, 0).UTC() // 2026-12-13T20:22:19Z
	started := time.UnixMilli(1797193337770)     // systemInitTimeMilliseconds in the options record
	first := Flow{
		Exporter:     netip.MustParseAddr("127.0.0.1"),
		ExportTime:   exportTime,
		SrcAddr:      netip.MustParseAddr("192.0.2.1"),
		DstAddr:      netip.MustParseAddr("192.0.2.2"),
		SrcPort:      20000,
		DstPort:      9000,
		Protocol:     17,
		Bytes:        256, // two packets of 128 bytes: the first and the eleventh of twenty
		Packets:      2,
		SamplingRate: 10,
		InInterface:  7,
		OutInterface: 7,
		Start:        started.Add(184 * time.Millisecond).UTC(),
		End:          started.Add(184 * time.Millisecond).UTC(),
	}
	if flows[0] != first {
		t.Errorf("got  %+v\nwant %+v", flows[0], first)
	}

	var packets, bytes, v4, v6 uint64
	for i := range flows {
		flow := &flows[i]
		packets += flow.Packets
		bytes += flow.Bytes
		if flow.SrcAddr.Is4() {
			v4++
		} else {
			v6++
		}

		if flow.SamplingRate != 10 {
			t.Errorf("flow %d: got a sampling rate of %v, want 10", i, flow.SamplingRate)
		}
		if flow.Protocol != 17 || flow.DstPort != 9000 || flow.InInterface != 7 {
			t.Errorf("flow %d: got protocol %d, destination port %d and interface %d", i, flow.Protocol, flow.DstPort, flow.InInterface)
		}
		if flow.Start.Before(started) || flow.End.Before(flow.Start) || flow.End.After(exportTime.Add(time.Second)) {
			t.Errorf("flow %d: got start %s and end %s, want them between %s and %s", i, flow.Start, flow.End, started, exportTime)
		}
		// Every counted flow reports two of its twenty packets; only the last flow is longer.
		if i < len(flows)-1 && flow.Packets != 2 {
			t.Errorf("flow %d: got %d packets, want 2", i, flow.Packets)
		}
	}
	// softflowd reported the same totals in its own statistics.
	if packets != 1014 || bytes != 130592 {
		t.Errorf("got %d packets and %d bytes, want 1014 and 130592", packets, bytes)
	}
	if v4 != 101 || v6 != 20 {
		t.Errorf("got %d IPv4 flows and %d IPv6 flows, want 101 and 20", v4, v6)
	}
}
