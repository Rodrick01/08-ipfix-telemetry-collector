package ipfix

import (
	"encoding/binary"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"ipfix-telemetry-collector/internal/metrics"
)

func newTestDecoder() *Decoder {
	return NewDecoder(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// message builds an IPFIX message with the given version and sets.
func message(version uint16, sets ...[]byte) []byte {
	msg := make([]byte, headerLength)
	binary.BigEndian.PutUint16(msg[0:2], version)
	binary.BigEndian.PutUint32(msg[12:16], 1) // observation domain
	for _, set := range sets {
		msg = append(msg, set...)
	}
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	return msg
}

// set builds a set with the given ID and body. declaredLength overrides the length field
// when it is not zero.
func set(id uint16, body []byte, declaredLength uint16) []byte {
	out := make([]byte, setHeaderLength, setHeaderLength+len(body))
	binary.BigEndian.PutUint16(out[0:2], id)
	length := uint16(setHeaderLength + len(body))
	if declaredLength != 0 {
		length = declaredLength
	}
	binary.BigEndian.PutUint16(out[2:4], length)
	return append(out, body...)
}

func TestParseUDPRejectsBadMessages(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		want    string
	}{
		{"too short", []byte{0, 10, 0, 4}, "too short"},
		{"NetFlow v9", message(9), "unsupported version"},
		{"set length below the header", message(ipfixVersion, set(256, nil, 2)), "invalid set length"},
		{"set past the end", message(ipfixVersion, set(256, []byte{1, 2}, 64)), "past the end"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := testutil.ToFloat64(metrics.ParseErrors)

			err := newTestDecoder().ParseUDP(tt.payload, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error containing %q", err, tt.want)
			}
			if got := testutil.ToFloat64(metrics.ParseErrors) - before; got != 1 {
				t.Errorf("parse errors went up by %v, want 1", got)
			}
		})
	}
}

func TestParseUDPAcceptsAnEmptyMessage(t *testing.T) {
	if err := newTestDecoder().ParseUDP(message(ipfixVersion), nil); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestDataSetWithoutTemplateIsDropped(t *testing.T) {
	before := testutil.ToFloat64(metrics.DataSetsDropped)

	payload := message(ipfixVersion, set(256, []byte{1, 2, 3, 4}, 0), set(257, []byte{5, 6}, 0))
	if err := newTestDecoder().ParseUDP(payload, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got := testutil.ToFloat64(metrics.DataSetsDropped) - before; got != 2 {
		t.Errorf("dropped data sets went up by %v, want 2", got)
	}
}
