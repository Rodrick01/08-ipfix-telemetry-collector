package ipfix

// sequenceTracker follows the sequence numbers of one exporter and observation domain.
//
// RFC 7011, section 10.3.2, makes the sequence number of a message the number of data
// records the exporter sent before it. softflowd, up to version 1.1.1 at least, sends
// the number of flow records it has sent so far with the ones of the message included,
// and leaves options records out of the count. The tracker takes the first message that
// fits one way and not the other as the sign of how the exporter counts, and measures
// gaps that way from then on.
//
// That first sign can mislead: a message that comes right after a loss fits the wrong
// way when the records lost are as many as the difference between the records of the
// messages around the loss. That loss is then not seen and the next message is measured
// the wrong way. The second message in a row that fits only the other way corrects the
// decision.
type sequenceTracker struct {
	// last is the sequence number of the previous message and records the number of
	// data records it carried. They are a reference only while known is true.
	last    uint32
	records uint32
	known   bool

	// counted is false when a data set of the previous message had no template, which
	// hides how many records it carried.
	counted bool

	// decided is set once a message has shown how the exporter counts, and inclusive
	// says that it counts the way softflowd does.
	decided   bool
	inclusive bool

	// doubts counts the messages that fit only the other way of counting since the last
	// one that fit only the decided way. The second one changes the decision.
	doubts int
}

// forget drops the reference, after a message that could not be read to its end.
func (s *sequenceTracker) forget() { s.known = false }

// follow takes the sequence number of a message, the flow and options records it
// carried, and whether every one of its data sets could be counted. It returns how many
// records are missing before the message, or that the number went backwards.
func (s *sequenceTracker) follow(number uint32, flows, options int, countable bool) (lost uint64, reset bool) {
	if s.known {
		before := s.last + s.records    // the records sent before this message
		after := s.last + uint32(flows) // the flow records sent up to the end of it

		// An expectation can only be checked when the count it is built on is known.
		fitsBefore := s.counted && number == before
		fitsAfter := countable && number == after

		// A message tells the two ways apart when it fits exactly one of them.
		if s.counted && countable && fitsBefore != fitsAfter {
			switch {
			case !s.decided:
				s.decided, s.inclusive = true, fitsAfter
			case fitsAfter == s.inclusive:
				s.doubts = 0
			default:
				s.doubts++
				if s.doubts == 2 {
					s.inclusive, s.doubts = fitsAfter, 0
				}
			}
		}

		expected, comparable := before, s.counted
		if s.decided && s.inclusive {
			expected, comparable = after, countable
		}
		inStep := number == expected || (!s.decided && (fitsBefore || fitsAfter))
		if comparable && !inStep {
			// The difference wraps around with the 32-bit counter.
			if gap := number - expected; gap < 1<<31 {
				lost = uint64(gap)
			} else {
				reset = true
			}
		}
	}

	s.last, s.records, s.counted, s.known = number, uint32(flows+options), countable, true
	return lost, reset
}
