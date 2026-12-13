// Package ipfix decodes IPFIX messages (RFC 7011) received over UDP.
//
// A Decoder keeps the templates of every exporter it hears from and turns data sets into
// flow records. It remembers the sampling rate an exporter announces and notes it on each
// flow. It also follows the sequence number of each exporter to count the records that
// never arrived.
package ipfix

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	ipfixVersion         = 10
	headerLength         = 16
	setHeaderLength      = 4
	templateSetID        = 2
	optionsTemplateSetID = 3
	minDataSetID         = 256
)

// Limits on the state kept for input that anyone can send over UDP.
const (
	// DefaultTemplateLifetime is how long a template is kept without being refreshed.
	// RFC 7011 leaves the value to the collector; exporters commonly refresh every ten
	// minutes, so this allows two refreshes to be lost.
	DefaultTemplateLifetime = 30 * time.Minute

	maxStreams            = 1024
	maxTemplatesPerStream = 1024
)

// streamKey identifies what RFC 7011 calls a transport session and an observation
// domain: templates, sampling rates and sequence numbers are scoped to it.
type streamKey struct {
	exporter netip.AddrPort
	domain   uint32
}

// stream is the state kept for one exporter and observation domain.
type stream struct {
	templates map[uint16]*Template

	// samplers holds the sampling rates announced in options records.
	samplers map[samplerKey]sampler

	// systemInit is when the exporter says it started, from an options record. Flow
	// times given as uptime are counted from it. It is zero while unknown, and it expires
	// like a template when systemInitSeen, the time it last arrived, gets old.
	systemInit     time.Time
	systemInitSeen time.Time

	// next is the sequence number expected in the next message. It is only meaningful
	// while synced is true.
	next   uint32
	synced bool
}

// Result is what one message carried.
type Result struct {
	// ObservationDomain and Sequence come from the message header. They are zero when
	// the header could not be read.
	ObservationDomain uint32
	Sequence          uint32

	Flows []Flow

	// Templates counts the template and options template records accepted.
	Templates int

	// OptionsRecords counts the data records described by an options template. They
	// carry no flow: the decoder takes the sampling rate from the ones that announce one.
	OptionsRecords int

	// DroppedDataSets counts the data sets whose template is not known.
	DroppedDataSets int

	// LostRecords is the gap between the sequence number expected and the one received.
	LostRecords uint64

	// SequenceReset is set when the sequence number went backwards, as it does when an
	// exporter restarts.
	SequenceReset bool

	// KnownExporter is set when the exporter has a place in the decoder, which it gets
	// by sending a template.
	KnownExporter bool
}

// Decoder decodes the messages of any number of exporters. It is safe for concurrent
// use.
type Decoder struct {
	lifetime time.Duration
	now      func() time.Time

	mu      sync.Mutex
	streams map[streamKey]*stream
}

// NewDecoder returns a decoder that forgets a template or a sampling rate when it has not
// been refreshed for lifetime. A lifetime of zero means DefaultTemplateLifetime.
func NewDecoder(lifetime time.Duration) *Decoder {
	if lifetime <= 0 {
		lifetime = DefaultTemplateLifetime
	}
	return &Decoder{
		lifetime: lifetime,
		now:      time.Now,
		streams:  make(map[streamKey]*stream),
	}
}

// Decode parses one IPFIX message sent by exporter. On an error, the templates accepted
// before the error are kept and the flows decoded before it are returned.
func (d *Decoder) Decode(payload []byte, exporter netip.AddrPort) (result Result, err error) {
	if len(payload) < headerLength {
		return result, fmt.Errorf("message too short: %d bytes", len(payload))
	}
	if version := binary.BigEndian.Uint16(payload[0:2]); version != ipfixVersion {
		return result, fmt.Errorf("unsupported version %d, want %d", version, ipfixVersion)
	}
	length := int(binary.BigEndian.Uint16(payload[2:4]))
	if length < headerLength || length > len(payload) {
		return result, fmt.Errorf("message length %d does not fit a datagram of %d bytes", length, len(payload))
	}
	exportTime := time.Unix(int64(binary.BigEndian.Uint32(payload[4:8])), 0).UTC()
	sequence := binary.BigEndian.Uint32(payload[8:12])
	domain := binary.BigEndian.Uint32(payload[12:16])
	result.ObservationDomain, result.Sequence = domain, sequence

	d.mu.Lock()
	defer d.mu.Unlock()

	// An exporter gets a place in the decoder once it has sent a template. Until then
	// there is nothing to remember about it, so stray datagrams cost no memory.
	key := streamKey{exporter: exporter, domain: domain}
	st, known := d.streams[key]
	result.KnownExporter = known
	if !known {
		st = &stream{templates: make(map[uint16]*Template)}
		defer func() {
			if len(st.templates) == 0 {
				return
			}
			if len(d.streams) >= maxStreams {
				if err == nil {
					err = fmt.Errorf("too many exporters: %d", len(d.streams))
				}
				return
			}
			d.streams[key] = st
			result.KnownExporter = true
		}()
	}
	now := d.now()

	base := Flow{Exporter: exporter.Addr().Unmap(), ObservationDomain: domain, ExportTime: exportTime}

	// countable stays true while every data set of the message could be counted. A data
	// set without a template hides how many records it carries.
	countable := true

	body := payload[headerLength:length]
	for len(body) > 0 {
		if len(body) < setHeaderLength {
			st.synced = false
			return result, errors.New("trailing bytes after the last set")
		}
		setID := binary.BigEndian.Uint16(body[0:2])
		setLength := int(binary.BigEndian.Uint16(body[2:4]))
		if setLength < setHeaderLength || setLength > len(body) {
			st.synced = false
			return result, fmt.Errorf("set %d has length %d with %d bytes left", setID, setLength, len(body))
		}
		content := body[setHeaderLength:setLength]

		switch {
		case setID == templateSetID || setID == optionsTemplateSetID:
			accepted, err := st.readTemplates(content, setID, now)
			result.Templates += accepted
			if err != nil {
				st.synced = false
				return result, err
			}

		case setID >= minDataSetID:
			template := st.lookup(setID, now, d.lifetime)
			if template == nil {
				result.DroppedDataSets++
				countable = false
				break
			}
			if err := d.decodeDataSet(st, content, template, base, now, &result); err != nil {
				st.synced = false
				return result, fmt.Errorf("data set %d: %w", setID, err)
			}

		default:
			st.synced = false
			return result, fmt.Errorf("reserved set ID %d", setID)
		}

		body = body[setLength:]
	}

	// The sequence number of a message is the number of data records sent before it.
	if st.synced && sequence != st.next {
		if gap := sequence - st.next; gap < 1<<31 {
			result.LostRecords = uint64(gap)
		} else {
			result.SequenceReset = true
		}
	}
	if countable {
		st.next = sequence + uint32(len(result.Flows)+result.OptionsRecords)
		st.synced = true
	} else {
		st.synced = false
	}

	return result, nil
}

// Templates returns the number of templates currently known.
func (d *Decoder) Templates() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	total := 0
	for _, st := range d.streams {
		total += len(st.templates)
	}
	return total
}

// Sweep forgets what expired, which is templates, sampling rates and the start time of an
// exporter, and the exporters left without any template. Call it from time to time, so an
// exporter that went away does not hold memory forever.
func (d *Decoder) Sweep() {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.now()
	for key, st := range d.streams {
		for id, template := range st.templates {
			if now.Sub(template.seen) > d.lifetime {
				delete(st.templates, id)
			}
		}
		for selector, known := range st.samplers {
			if now.Sub(known.seen) > d.lifetime {
				delete(st.samplers, selector)
			}
		}
		if now.Sub(st.systemInitSeen) > d.lifetime {
			st.systemInit = time.Time{}
		}
		if len(st.templates) == 0 {
			delete(d.streams, key)
		}
	}
}

// readTemplates reads the records of a template set or an options template set. It
// returns how many templates it stored.
func (st *stream) readTemplates(content []byte, setID uint16, now time.Time) (int, error) {
	options := setID == optionsTemplateSetID
	accepted := 0

	// Fewer than four bytes cannot hold a record: they are padding.
	for len(content) >= 4 {
		template, size, err := parseTemplateRecord(content, options)
		if err != nil {
			return accepted, err
		}
		content = content[size:]

		switch {
		case len(template.Fields) > 0:
			if _, known := st.templates[template.ID]; !known && len(st.templates) >= maxTemplatesPerStream {
				return accepted, fmt.Errorf("too many templates: %d", len(st.templates))
			}
			template.seen = now
			st.templates[template.ID] = template
			accepted++

		case template.ID == setID:
			// A withdrawal that names the set ID withdraws every template of that kind.
			for id, known := range st.templates {
				if known.IsOptions() == options {
					delete(st.templates, id)
				}
			}

		case template.ID >= minTemplateID:
			delete(st.templates, template.ID)

		default:
			// A zero ID with no fields is padding: nothing follows it.
			return accepted, nil
		}
	}
	return accepted, nil
}

// lookup returns the template with the given ID, unless it expired.
func (st *stream) lookup(id uint16, now time.Time, lifetime time.Duration) *Template {
	template, ok := st.templates[id]
	if !ok {
		return nil
	}
	if now.Sub(template.seen) > lifetime {
		delete(st.templates, id)
		return nil
	}
	return template
}

// decodeDataSet decodes every record of a data set. A flow record is added to the result
// with the sampling rate that applies to it, and with its times dated when it gives them
// as uptime. An options record is counted, and the sampling rate or the start time it
// announces is remembered in st. Bytes left over that cannot hold a record are padding.
func (d *Decoder) decodeDataSet(st *stream, content []byte, template *Template, base Flow, now time.Time, result *Result) error {
	if !template.IsOptions() {
		// minLength is the shortest record, so this is the most the set can hold.
		result.Flows = slices.Grow(result.Flows, len(content)/template.minLength)
	}

	for len(content) >= template.minLength {
		rec := record{flow: base}
		size, err := decodeRecord(content, template, &rec)
		if err != nil {
			return err
		}
		content = content[size:]

		if template.IsOptions() {
			result.OptionsRecords++
			st.learnSystemInit(&rec.uptime, now)
			if err := st.learnSampling(&rec.sampling, now); err != nil {
				return err
			}
		} else {
			st.resolveTimes(&rec, now, d.lifetime)
			rec.flow.SamplingRate = st.samplingRate(&rec.sampling, now, d.lifetime)
			result.Flows = append(result.Flows, rec.flow)
		}
	}
	return nil
}
