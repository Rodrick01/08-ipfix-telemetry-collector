// Package ipfix parses IPFIX messages (RFC 7011).
//
// It is a skeleton: it validates the message header and walks the sets, but it does not
// store templates or decode data records yet.
package ipfix

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"ipfix-telemetry-collector/internal/metrics"
)

const (
	ipfixVersion         = 10
	headerLength         = 16
	setHeaderLength      = 4
	templateSetID        = 2
	optionsTemplateSetID = 3
	minDataSetID         = 256
)

// FieldSpecifier is one field of a template.
type FieldSpecifier struct {
	InformationElementID uint16
	FieldLength          uint16
}

// TemplateRecord describes the layout of the data records that use it.
type TemplateRecord struct {
	TemplateID uint16
	FieldCount uint16
	Fields     []FieldSpecifier
}

// Decoder parses IPFIX messages and keeps the templates it has seen, by observation
// domain and template ID.
type Decoder struct {
	logger *slog.Logger

	mu        sync.RWMutex
	templates map[uint32]map[uint16]*TemplateRecord
}

// NewDecoder returns a decoder with no templates.
func NewDecoder(logger *slog.Logger) *Decoder {
	return &Decoder{
		logger:    logger,
		templates: make(map[uint32]map[uint16]*TemplateRecord),
	}
}

// ParseUDP parses one IPFIX message as it was read from a UDP datagram.
func (d *Decoder) ParseUDP(payload []byte, remote net.Addr) error {
	if len(payload) < headerLength {
		metrics.ParseErrors.Inc()
		return fmt.Errorf("message too short: %d bytes", len(payload))
	}

	version := binary.BigEndian.Uint16(payload[0:2])
	if version != ipfixVersion {
		metrics.ParseErrors.Inc()
		return fmt.Errorf("unsupported version %d, want %d", version, ipfixVersion)
	}

	// Bytes 2 to 12 hold the message length, the export time and the sequence number.
	// None of them is used yet.
	domainID := binary.BigEndian.Uint32(payload[12:16])

	offset := headerLength
	for offset+setHeaderLength <= len(payload) {
		setID := binary.BigEndian.Uint16(payload[offset : offset+2])
		setLength := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))

		if setLength < setHeaderLength {
			metrics.ParseErrors.Inc()
			return fmt.Errorf("invalid set length %d", setLength)
		}
		if offset+setLength > len(payload) {
			metrics.ParseErrors.Inc()
			return fmt.Errorf("set %d runs past the end of the message", setID)
		}

		body := payload[offset+setHeaderLength : offset+setLength]
		switch {
		case setID == templateSetID || setID == optionsTemplateSetID:
			d.parseTemplateSet(domainID, body)
		case setID >= minDataSetID:
			d.parseDataSet(domainID, setID, body)
		}

		offset += setLength
	}

	return nil
}

// parseTemplateSet is a placeholder. It makes room for the observation domain, but it
// does not read or store the template records.
func (d *Decoder) parseTemplateSet(domainID uint32, _ []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if _, ok := d.templates[domainID]; !ok {
		d.templates[domainID] = make(map[uint16]*TemplateRecord)
	}
	d.logger.Debug("template set received, not stored", slog.Uint64("domain", uint64(domainID)))
}

// parseDataSet looks up the template of a data set. No template is stored yet, so every
// data set is counted as dropped. The records themselves are not decoded.
func (d *Decoder) parseDataSet(domainID uint32, templateID uint16, _ []byte) {
	d.mu.RLock()
	template := d.templates[domainID][templateID]
	d.mu.RUnlock()

	if template == nil {
		metrics.DataSetsDropped.Inc()
		return
	}
	metrics.FlowsProcessed.Inc()
}
