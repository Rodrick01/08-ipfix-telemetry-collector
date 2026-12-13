package ipfix

import (
	"encoding/binary"
	"net/netip"
)

// Helpers that build IPFIX messages for the tests.

var (
	exporterA = netip.MustParseAddrPort("192.0.2.1:4739")
	exporterB = netip.MustParseAddrPort("192.0.2.2:4739")
)

const testExportTime = 1_700_000_000

// message builds a message with the given sequence number, observation domain and sets.
func message(sequence, domain uint32, sets ...[]byte) []byte {
	msg := make([]byte, headerLength)
	binary.BigEndian.PutUint16(msg[0:2], ipfixVersion)
	binary.BigEndian.PutUint32(msg[4:8], testExportTime)
	binary.BigEndian.PutUint32(msg[8:12], sequence)
	binary.BigEndian.PutUint32(msg[12:16], domain)
	for _, set := range sets {
		msg = append(msg, set...)
	}
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(msg)))
	return msg
}

// set builds a set with the given ID from the concatenation of parts.
func set(id uint16, parts ...[]byte) []byte {
	out := make([]byte, setHeaderLength)
	binary.BigEndian.PutUint16(out[0:2], id)
	for _, part := range parts {
		out = append(out, part...)
	}
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	return out
}

// pad appends n zero bytes to a set and fixes its length.
func pad(s []byte, n int) []byte {
	out := append(append([]byte{}, s...), make([]byte, n)...)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	return out
}

func fieldBytes(fields []Field) []byte {
	var out []byte
	for _, f := range fields {
		id := f.ID
		if f.Enterprise != 0 {
			id |= enterpriseBit
		}
		out = binary.BigEndian.AppendUint16(out, id)
		out = binary.BigEndian.AppendUint16(out, f.Length)
		if f.Enterprise != 0 {
			out = binary.BigEndian.AppendUint32(out, f.Enterprise)
		}
	}
	return out
}

// templateRecord builds a template record. With no fields it is a withdrawal.
func templateRecord(id uint16, fields ...Field) []byte {
	out := binary.BigEndian.AppendUint16(nil, id)
	out = binary.BigEndian.AppendUint16(out, uint16(len(fields)))
	return append(out, fieldBytes(fields)...)
}

// optionsTemplateRecord builds an options template record with the given scope count.
func optionsTemplateRecord(id uint16, scope uint16, fields ...Field) []byte {
	out := binary.BigEndian.AppendUint16(nil, id)
	out = binary.BigEndian.AppendUint16(out, uint16(len(fields)))
	out = binary.BigEndian.AppendUint16(out, scope)
	return append(out, fieldBytes(fields)...)
}

// v4Fields is the template most tests use: an IPv4 five-tuple with byte and packet
// counts. One record takes 29 bytes.
var v4Fields = []Field{
	{ID: ieSourceIPv4Address, Length: 4},
	{ID: ieDestinationIPv4Address, Length: 4},
	{ID: ieSourceTransportPort, Length: 2},
	{ID: ieDestinationTransportPort, Length: 2},
	{ID: ieProtocolIdentifier, Length: 1},
	{ID: ieOctetDeltaCount, Length: 8},
	{ID: iePacketDeltaCount, Length: 8},
}

// v4Record builds one record laid out as v4Fields.
func v4Record(src, dst string, srcPort, dstPort uint16, protocol uint8, bytes, packets uint64) []byte {
	out := append([]byte{}, netip.MustParseAddr(src).AsSlice()...)
	out = append(out, netip.MustParseAddr(dst).AsSlice()...)
	out = binary.BigEndian.AppendUint16(out, srcPort)
	out = binary.BigEndian.AppendUint16(out, dstPort)
	out = append(out, protocol)
	out = binary.BigEndian.AppendUint64(out, bytes)
	out = binary.BigEndian.AppendUint64(out, packets)
	return out
}

// v4Template is a template set that defines template 256 as v4Fields.
func v4Template() []byte {
	return set(templateSetID, templateRecord(256, v4Fields...))
}

// octets encodes value as a big-endian integer of the given length.
func octets(length int, value uint64) []byte {
	out := make([]byte, length)
	for i := length - 1; i >= 0; i-- {
		out[i] = byte(value)
		value >>= 8
	}
	return out
}

// join concatenates the parts of a record.
func join(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}
