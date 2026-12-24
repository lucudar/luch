package app

import "time"

// monitorPolicy decides when to probe the active server, from the traffic counters alone.
//
//   - A big download in the last window (>= bigFlow in flowWindow) proves the server works:
//     the TSPU freeze stops every connection after ~16 KB, so 1 MB in 15 s cannot come
//     through a frozen server. No probe is spent.
//   - Requests went out after the last downlink and nothing came back for stallAfter: the
//     usual look of a fresh freeze. Probe now (at most every 2*stallAfter).
//   - Small traffic: probe every active (45 s, as before, but 32 KB instead of 128 KB).
//   - Idle: probe every idle (3 min).
//
// Cost on a metered subscription: idle ~ 480 probes x 32 KB ~ 15 MB a day; small traffic
// all day ~ 61 MB; big downloads ~ 0 (was ~ 245 MB a day at 128 KB every 45 s).
type monitorPolicy struct {
	idle, active, stallAfter, flowWindow time.Duration
	bigFlow                              int64

	lastProbe   time.Time // last probe or proof that the server works
	lastStall   time.Time // last probe started by the stall rule
	lastDownAt  time.Time
	upSinceDown int64
	prevUp      int64
	prevDown    int64
	started     bool
	samples     []sample
}

type sample struct {
	at       time.Time
	up, down int64
}

func newMonitorPolicy(idle, active time.Duration, now time.Time) *monitorPolicy {
	return &monitorPolicy{idle: idle, active: active, stallAfter: 10 * time.Second, flowWindow: 15 * time.Second,
		bigFlow: 1 << 20, lastProbe: now, lastDownAt: now}
}

func (m *monitorPolicy) probed(now time.Time) { m.lastProbe = now }

// observe takes cumulative byte counters and says whether to probe now and why.
func (m *monitorPolicy) observe(now time.Time, up, down int64) (bool, string) {
	if !m.started || up < m.prevUp || down < m.prevDown {
		m.prevUp, m.prevDown, m.started = up, down, true
		m.samples = m.samples[:0]
	}
	du, dd := up-m.prevUp, down-m.prevDown
	m.prevUp, m.prevDown = up, down
	m.samples = append(m.samples, sample{now, up, down})
	keep := now.Add(-max(m.flowWindow, m.active))
	for len(m.samples) > 1 && m.samples[0].at.Before(keep) {
		m.samples = m.samples[1:]
	}
	if dd > 512 {
		m.lastDownAt, m.upSinceDown = now, 0
	} else {
		m.upSinceDown += du
	}
	// Stall: checked first, a big download a moment ago does not excuse it.
	if m.upSinceDown > 0 && now.Sub(m.lastDownAt) >= m.stallAfter && now.Sub(m.lastStall) >= 2*m.stallAfter {
		m.lastStall, m.lastProbe = now, now
		return true, "запросы уходят, ответа нет"
	}
	// Big flow in the window: the server demonstrably works.
	if d := down - m.at(now.Add(-m.flowWindow)).down; d >= m.bigFlow {
		m.lastProbe = now
		return false, ""
	}
	since := now.Sub(m.lastProbe)
	switch {
	case m.trafficSince(now.Add(-m.active)) && since >= m.active:
		m.lastProbe = now
		return true, "плановая, идёт трафик"
	case since >= m.idle:
		m.lastProbe = now
		return true, "плановая, простой"
	}
	return false, ""
}

// at returns the oldest sample not older than t (or the oldest kept).
func (m *monitorPolicy) at(t time.Time) sample {
	for _, s := range m.samples {
		if !s.at.Before(t) {
			return s
		}
	}
	return m.samples[len(m.samples)-1]
}

func (m *monitorPolicy) trafficSince(t time.Time) bool {
	s := m.at(t)
	return m.prevUp+m.prevDown > s.up+s.down
}
