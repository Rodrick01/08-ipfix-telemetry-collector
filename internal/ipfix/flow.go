package ipfix

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// Information elements this collector reads into a flow. The IDs come from the IANA
// IPFIX registry. The ones about sampling are in sampling.go and the ones about times
// counted from the start of the exporter in uptime.go. Every other element is skipped by
// its length.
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

	// Bytes and Packets are the counts as the exporter reported them. When it samples,
	// they cover the sampled packets only.
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`

	// SamplingRate says how the exporter picked the packets it counted: one in
	// SamplingRate. It is 1 when the exporter announced that it counts every packet and 0
	// when it announced nothing.
	SamplingRate float64 `json:"sampling_rate"`

	InInterface  uint32 `json:"in_interface"`
	OutInterface uint32 `json:"out_interface"`
	SrcAS        uint32 `json:"src_as"`
	DstAS        uint32 `json:"dst_as"`

	Start time.Time `json:"start,omitzero"`
	End   time.Time `json:"end,omitzero"`
}

// Scale returns the factor that turns Bytes and Packets into an estimate of the traffic
// the exporter saw: the sampling rate, or 1 when none is known.
func (f *Flow) Scale() float64 {
	if f.SamplingRate > 0 {
		return f.SamplingRate
	}
	return 1
}

// record is what one data record carried: the flow, and the elements that need the state
// of the exporter to be understood, which are the ones about sampling and the times
// counted from the start of the exporter.
type record struct {
	flow     Flow
	sampling samplingElements
	uptime   uptimeElements
}

// decodeRecord reads one record laid out as t from the start of b. It fills rec with the
// elements it knows and returns the number of bytes the record took.
func decodeRecord(b []byte, t *Template, rec *record) (int, error) {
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
			rec.set(field.ID, b[offset:offset+length])
		}
		offset += length
	}
	return offset, nil
}

// set stores the value of one information element. Elements it does not know, and
// values with a length the element cannot have, are ignored.
func (r *record) set(id uint16, value []byte) {
	f := &r.flow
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
		f.Start = date(unsigned(value), 1000)
	case ieFlowEndSeconds:
		f.End = date(unsigned(value), 1000)
	case ieFlowStartMilliseconds:
		f.Start = date(unsigned(value), 1)
	case ieFlowEndMilliseconds:
		f.End = date(unsigned(value), 1)

	case ieFlowStartSysUpTime:
		r.uptime.start = uint32(unsigned(value))
		r.uptime.hasStart = true
	case ieFlowEndSysUpTime:
		r.uptime.end = uint32(unsigned(value))
		r.uptime.hasEnd = true
	case ieSystemInitTimeMilliseconds:
		// Zero is what an exporter sends when it does not know: nothing started in 1970.
		if started := unsigned(value); started != 0 {
			r.uptime.systemInit = date(started, 1)
		}

	case ieSamplingInterval, ieSamplerRandomInterval:
		r.sampling.interval = unsigned(value)
		r.sampling.present = true
	case ieSamplingPacketInterval:
		r.sampling.packetInterval = unsigned(value)
		r.sampling.present = true
	case ieSamplingPacketSpace:
		r.sampling.packetSpace = unsigned(value)
		r.sampling.hasPacketSpace = true
		r.sampling.present = true
	case ieSamplingSize:
		r.sampling.size = unsigned(value)
		r.sampling.present = true
	case ieSamplingPopulation:
		r.sampling.population = unsigned(value)
		r.sampling.present = true
	case ieSamplingProbability:
		r.sampling.probability = float(value)
		r.sampling.present = true
	case ieSelectorID, ieSamplerID:
		r.sampling.selector = unsigned(value)
		r.sampling.hasSelector = true
	}
}

// lastMillisecond is 9999-12-31T23:59:59.999Z in milliseconds since 1970.
const lastMillisecond = 253402300799999

// date turns a count of seconds or milliseconds since 1970 into a time; unit is the
// milliseconds in one count. A value past the year 9999 is not a date an exporter means
// and cannot be written as JSON: it gives the zero time, as if the element was missing.
func date(count, unit uint64) time.Time {
	if count > lastMillisecond/unit {
		return time.Time{}
	}
	return time.UnixMilli(int64(count * unit)).UTC()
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
