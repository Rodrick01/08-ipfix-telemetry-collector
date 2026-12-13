// Package sink writes decoded flows out of the collector.
package sink

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/Rodrick01/08-ipfix-telemetry-collector/internal/ipfix"
)

// Sink receives the flows of each message.
type Sink interface {
	Write(flows []ipfix.Flow) error
	Close() error
}

// Open returns the sink named by target: "none" drops the flows, "stdout" prints them,
// and anything else is a file that flows are appended to. Flows are written as JSON, one
// object per line.
func Open(target string) (Sink, error) {
	switch target {
	case "", "none":
		return discard{}, nil
	case "stdout":
		return NewJSONLines(os.Stdout, nil), nil
	default:
		file, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, fmt.Errorf("opening %s: %w", target, err)
		}
		return NewJSONLines(file, file), nil
	}
}

type discard struct{}

func (discard) Write([]ipfix.Flow) error { return nil }
func (discard) Close() error             { return nil }

// JSONLines writes each flow as one JSON object on its own line.
type JSONLines struct {
	mu     sync.Mutex
	out    *bufio.Writer
	enc    *json.Encoder
	closer io.Closer
}

// NewJSONLines returns a sink that writes to w. closer, when it is not nil, is closed
// together with the sink.
func NewJSONLines(w io.Writer, closer io.Closer) *JSONLines {
	out := bufio.NewWriter(w)
	return &JSONLines{out: out, enc: json.NewEncoder(out), closer: closer}
}

// Write implements Sink. It flushes after every call, so a message is never left half
// written.
func (s *JSONLines) Write(flows []ipfix.Flow) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range flows {
		if err := s.enc.Encode(&flows[i]); err != nil {
			return err
		}
	}
	return s.out.Flush()
}

// Close implements Sink.
func (s *JSONLines) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	err := s.out.Flush()
	if s.closer != nil {
		if closeErr := s.closer.Close(); err == nil {
			err = closeErr
		}
	}
	return err
}
