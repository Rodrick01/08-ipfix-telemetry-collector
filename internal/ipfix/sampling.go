package ipfix

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

// An exporter that samples reports the bytes and packets of the packets it picked, not
// of the traffic it saw. It says how it picked them in the elements below, which arrive
// in an options record or in the flow record itself. The IDs and their meaning come from
// the IANA IPFIX registry; the sections are the ones of RFC 5476 that say how a selector
// is reported.
//
//	 34 samplingInterval        one packet in this many (deprecated, still sent)
//	 50 samplerRandomInterval   one packet in this many, at random (deprecated)
//	305 samplingPacketInterval  packets taken in a row         systematic count-based
//	306 samplingPacketSpace     packets skipped between rows   sampling, section 6.5.2.1
//	309 samplingSize            packets taken                  random n-out-of-N
//	310 samplingPopulation      out of this many               sampling, section 6.5.2.3
//	311 samplingProbability     chance that a packet is taken  section 6.5.2.4
//	302 selectorId              names the selector a rate belongs to
//	 48 samplerId               the same, deprecated in favor of 302
//
// selectorAlgorithm (304), samplingAlgorithm (35) and samplerMode (49) are not read: the
// elements above already tell the methods apart. Time-based sampling (307, 308) and the
// filters give no ratio of packets, so they announce no rate here.
const (
	ieSamplingInterval       = 34
	ieSamplerID              = 48
	ieSamplerRandomInterval  = 50
	ieSelectorID             = 302
	ieSamplingPacketInterval = 305
	ieSamplingPacketSpace    = 306
	ieSamplingSize           = 309
	ieSamplingPopulation     = 310
	ieSamplingProbability    = 311
)

const (
	// maxSamplingRate is the highest rate taken as true: the elements that carry one are
	// 32 bits wide. It also keeps a made-up rate from turning the estimates into infinity.
	maxSamplingRate = 1 << 32

	// maxSamplersPerStream limits the sampling rates remembered for one exporter and
	// observation domain.
	maxSamplersPerStream = 64
)

// samplingElements holds the sampling elements of one record.
type samplingElements struct {
	// present is set when the record carries any element that announces a rate.
	present bool

	interval       uint64 // samplingInterval or samplerRandomInterval
	packetInterval uint64
	packetSpace    uint64
	hasPacketSpace bool
	size           uint64
	population     uint64
	probability    float64

	selector    uint64 // selectorId or samplerId
	hasSelector bool
}

// rate works out the sampling rate the elements announce: the exporter took one packet
// in that many. It reports false when they announce none, or one that cannot be true.
func (s *samplingElements) rate() (float64, bool) {
	var rate float64
	switch {
	case s.packetInterval > 0 && s.hasPacketSpace:
		rate = (float64(s.packetInterval) + float64(s.packetSpace)) / float64(s.packetInterval)
	case s.size > 0 && s.population >= s.size:
		rate = float64(s.population) / float64(s.size)
	case s.probability > 0 && s.probability <= 1:
		rate = 1 / s.probability
	case s.interval > 0:
		rate = float64(s.interval)
	default:
		return 0, false
	}
	if rate > maxSamplingRate {
		return 0, false
	}
	return rate, true
}

// float reads a float64, which IPFIX lets an exporter send as a float32. Any other
// length gives zero.
func float(value []byte) float64 {
	switch len(value) {
	case 8:
		return math.Float64frombits(binary.BigEndian.Uint64(value))
	case 4:
		return float64(math.Float32frombits(binary.BigEndian.Uint32(value)))
	default:
		return 0
	}
}

// samplerKey says which flows an announced rate is for: the ones that name the selector
// or, when named is false, the ones of the stream that name none.
type samplerKey struct {
	selector uint64
	named    bool
}

// sampler is a sampling rate announced in an options record.
type sampler struct {
	rate float64

	// seen is when the rate last arrived. Like a template, it expires when the exporter
	// stops repeating it.
	seen time.Time
}

// learnSampling remembers the rate an options record announces. An announcement that
// gives no usable rate makes the stream forget the one it had: an unknown rate is better
// than one the exporter has replaced.
func (st *stream) learnSampling(s *samplingElements, now time.Time) error {
	if !s.present {
		return nil
	}
	key := samplerKey{selector: s.selector, named: s.hasSelector}

	rate, ok := s.rate()
	if !ok {
		delete(st.samplers, key)
		return nil
	}
	if _, known := st.samplers[key]; !known && len(st.samplers) >= maxSamplersPerStream {
		return fmt.Errorf("too many sampling rates: %d", len(st.samplers))
	}
	if st.samplers == nil {
		st.samplers = make(map[samplerKey]sampler)
	}
	st.samplers[key] = sampler{rate: rate, seen: now}
	return nil
}

// samplingRate returns the rate that applies to a flow record: the one the record
// carries, else the one announced for the selector it names, else the one announced for
// the stream. It returns zero when there is none.
func (st *stream) samplingRate(s *samplingElements, now time.Time, lifetime time.Duration) float64 {
	if s.present {
		if rate, ok := s.rate(); ok {
			return rate
		}
	}
	if len(st.samplers) == 0 {
		return 0
	}
	if s.hasSelector {
		if rate := st.announcedRate(samplerKey{selector: s.selector, named: true}, now, lifetime); rate > 0 {
			return rate
		}
	}
	return st.announcedRate(samplerKey{}, now, lifetime)
}

// announcedRate returns the rate remembered under key, unless it expired.
func (st *stream) announcedRate(key samplerKey, now time.Time, lifetime time.Duration) float64 {
	known, ok := st.samplers[key]
	if !ok {
		return 0
	}
	if now.Sub(known.seen) > lifetime {
		delete(st.samplers, key)
		return 0
	}
	return known.rate
}
