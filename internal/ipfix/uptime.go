package ipfix

import "time"

// Some exporters, softflowd among them, do not date a flow: they give its start and end
// in milliseconds since the exporter started, and say when that was in an options record
// or in the flow record itself. The IDs come from the IANA IPFIX registry.
const (
	ieFlowEndSysUpTime           = 21
	ieFlowStartSysUpTime         = 22
	ieSystemInitTimeMilliseconds = 160
)

// uptimeWrap is how long a 32-bit count of milliseconds runs before it starts again:
// a little under fifty days.
const uptimeWrap = (1 << 32) * time.Millisecond

// uptimeElements holds the uptime elements of one record.
type uptimeElements struct {
	start, end       uint32
	hasStart, hasEnd bool

	// systemInit is when the exporter started. It is zero when the record does not say.
	systemInit time.Time
}

// learnSystemInit remembers when an options record says the exporter started.
func (st *stream) learnSystemInit(u *uptimeElements, now time.Time) {
	if u.systemInit.IsZero() {
		return
	}
	st.systemInit = u.systemInit
	st.systemInitSeen = now
}

// resolveTimes dates the start and the end of a flow that gives them as uptime. It needs
// to know when the exporter started, from the record or from an earlier options record;
// without that the times stay unset. Times the exporter gave as dates are kept.
func (st *stream) resolveTimes(rec *record, now time.Time, lifetime time.Duration) {
	u := &rec.uptime
	if !u.hasStart && !u.hasEnd {
		return
	}

	systemInit := u.systemInit
	if systemInit.IsZero() {
		if st.systemInit.IsZero() {
			return
		}
		if now.Sub(st.systemInitSeen) > lifetime {
			st.systemInit = time.Time{}
			return
		}
		systemInit = st.systemInit
	}

	flow := &rec.flow
	if u.hasStart && flow.Start.IsZero() {
		flow.Start = fromUptime(systemInit, u.start, flow.ExportTime)
	}
	if u.hasEnd && flow.End.IsZero() {
		flow.End = fromUptime(systemInit, u.end, flow.ExportTime)
	}
}

// fromUptime returns the time uptime milliseconds after systemInit. When the exporter has
// been up for longer than the counter runs, the counter has started again and the plain
// sum falls whole runs behind: the result is then moved forward by as many runs as fit
// before the export time of the message. A result past the year 9999 gives the zero
// time, as date does.
func fromUptime(systemInit time.Time, uptime uint32, exportTime time.Time) time.Time {
	t := systemInit.Add(time.Duration(uptime) * time.Millisecond)
	if behind := exportTime.Sub(t); behind >= uptimeWrap {
		t = t.Add(behind / uptimeWrap * uptimeWrap)
	}
	if t.UnixMilli() > lastMillisecond {
		return time.Time{}
	}
	return t
}
