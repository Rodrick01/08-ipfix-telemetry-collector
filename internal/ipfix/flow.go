package ipfix

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// Information elements this collector reads. The IDs come from the IANA IPFIX registry.
// Every other element is skipped by its length.
const (
	ieOctetDeltaCount          = 1
	iePacketDeltaCount         = 2
	ieProtocolIdentifier       = 4
	ieSourceTransportPort      = 7
	ieSourceIPv4Address        = 8
	ieIngressInterface         = 10
	ieDestinationTransportPort = 11
	ieDestinationIPv4Address   = 12
	ieEgressInterface          = 14
	ieBGPSourceASNumber        = 16
	ieBGPDestinationASNumber   = 17
	ieSourceIPv6Address        = 27
	ieDestinationIPv6Address   = 28
	ieFlowStartSeconds         = 150
	ieFlowEndSeconds           = 151
	ieFlowStartMilliseconds    = 152
	ieFlowEndMilliseconds      = 153
)

// Flow is one decoded flow record. A field the exporter did not send keeps its zero
// value.
type Flow struct {
	Exporter          netip.Addr `json:"exporter"`
	ObservationDomain uint32     `json:"observation_domain"`
	ExportTime        time.Time  `json:"export_time"`

	SrcAddr  netip.Addr `json:"src_addr,omitzero"`
	DstAddr  netip.Addr `json:"dst_addr,omitzero"`
	SrcPort  uint16     `json:"src_port"`
	DstPort  uint16     `json:"dst_port"`
	Protocol uint8      `json:"protocol"`

	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`

	InInterface  uint32 `json:"in_interface"`
	OutInterface uint32 `json:"out_interface"`
	SrcAS        uint32 `json:"src_as"`
	DstAS        uint32 `json:"dst_as"`

	Start time.Time `json:"start,omitzero"`
	End   time.Time `json:"end,omitzero"`
}

// decodeRecord reads one record laid out as t from the start of b. It fills flow with the
// elements it knows and returns the number of bytes the record took.
func decodeRecord(b []byte, t *Template, flow *Flow) (int, error) {
	offset := 0
	for _, field := range t.Fields {
		length := int(field.Length)

		if field.Length == variableLength {
			// One length octet, or 255 followed by a two-octet length.
			if len(b) < offset+1 {
				return 0, errors.New("record cut short at a variable-length field")
			}
			length = int(b[offset])
			offset++
			if length == 255 {
				if len(b) < offset+2 {
					return 0, errors.New("record cut short at a variable-length field")
				}
				length = int(binary.BigEndian.Uint16(b[offset : offset+2]))
				offset += 2
			}
		}

		if len(b) < offset+length {
			return 0, errors.New("record cut short")
		}
		if field.Enterprise == 0 {
			flow.set(field.ID, b[offset:offset+length])
		}
		offset += length
	}
	return offset, nil
}

// set stores the value of one information element. Elements it does not know, and
// values with a length the element cannot have, are ignored.
func (f *Flow) set(id uint16, value []byte) {
	switch id {
	case ieOctetDeltaCount:
		f.Bytes = unsigned(value)
	case iePacketDeltaCount:
		f.Packets = unsigned(value)
	case ieProtocolIdentifier:
		f.Protocol = uint8(unsigned(value))
	case ieSourceTransportPort:
		f.SrcPort = uint16(unsigned(value))
	case ieDestinationTransportPort:
		f.DstPort = uint16(unsigned(value))
	case ieIngressInterface:
		f.InInterface = uint32(unsigned(value))
	case ieEgressInterface:
		f.OutInterface = uint32(unsigned(value))
	case ieBGPSourceASNumber:
		f.SrcAS = uint32(unsigned(value))
	case ieBGPDestinationASNumber:
		f.DstAS = uint32(unsigned(value))
	case ieSourceIPv4Address, ieSourceIPv6Address:
		if addr, ok := netip.AddrFromSlice(value); ok {
			f.SrcAddr = addr
		}
	case ieDestinationIPv4Address, ieDestinationIPv6Address:
		if addr, ok := netip.AddrFromSlice(value); ok {
			f.DstAddr = addr
		}
	case ieFlowStartSeconds:
		f.Start = time.Unix(int64(unsigned(value)), 0).UTC()
	case ieFlowEndSeconds:
		f.End = time.Unix(int64(unsigned(value)), 0).UTC()
	case ieFlowStartMilliseconds:
		f.Start = time.UnixMilli(int64(unsigned(value))).UTC()
	case ieFlowEndMilliseconds:
		f.End = time.UnixMilli(int64(unsigned(value))).UTC()
	}
}

// unsigned reads a big-endian unsigned integer of one to eight octets. IPFIX lets an
// exporter send an integer in fewer octets than its type has.
func unsigned(value []byte) uint64 {
	if len(value) == 0 || len(value) > 8 {
		return 0
	}
	var n uint64
	for _, b := range value {
		n = n<<8 | uint64(b)
	}
	return n
}
