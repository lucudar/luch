package app

import (
	"context"
	"time"

	"luch/internal/core"
)

type luchRenewer interface {
	Renew(ctx context.Context) (core.ApplyResult, error)
}

type luchStatser interface {
	Stats(ctx context.Context) (core.LuchStats, error)
}

// luchWatch runs for every connection and acts only while it is carried by luch-core.
// Another network (NetworkID changed to another known network) or a wake from sleep (see
// wakeDetector) starts a new
// generation of connections in luch-core: its outbounds are renewed, so nothing waits on
// connections of the old network, while the TUN adapter, DNS, our filters and the process
// stay. Routing-table noise (the same network, or "unknown" for a moment) does nothing.
// Every 10 minutes the core's counters go to the log.
func (a *App) luchWatch(c *connection) {
	const tick = 5 * time.Second
	t := time.NewTicker(tick)
	defer t.Stop()
	lastNet := a.opt.NetworkID()
	susp, ok := suspendedClock()
	wake := newWakeDetector(time.Now(), susp, ok)
	var lastRenew time.Time
	lastStats := time.Now()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			// time.Now, not the tick's time: a tick can be stale or stand for dropped ones.
			susp, ok := suspendedClock()
			woke := wake.observe(time.Now(), susp, ok, tick)
			c.mu.Lock()
			inst := c.inst
			c.mu.Unlock()
			r, ok := inst.(luchRenewer)
			if !ok {
				continue
			}
			why := ""
			if woke {
				why = "компьютер проснулся"
			}
			if id := a.opt.NetworkID(); knownNet(id) {
				if knownNet(lastNet) && id != lastNet {
					why = "сеть сменилась"
				}
				lastNet = id
			}
			if why != "" && time.Since(lastRenew) > 15*time.Second {
				lastRenew = time.Now()
				ctx, cancel := context.WithTimeout(c.ctx, 30*time.Second)
				res, err := r.Renew(ctx)
				cancel()
				if err != nil {
					a.logf("app", "luch-core: %s, новое поколение соединений не удалось: %v", why, err)
				} else {
					a.logf("app", "luch-core: %s: новое поколение соединений за %.0f мс (обновлены %v); TUN, DNS и kill switch те же", why, res.Ms, res.Replaced)
				}
			}
			if time.Since(lastStats) >= 10*time.Minute {
				lastStats = time.Now()
				if h := a.coreHealth(c); h != "" {
					a.logf("app", "luch-core: %s", h)
				}
			}
		}
	}
}

// coreHealth is luch-core's counters as one line ("" for xray.exe or when it does not answer).
func (a *App) coreHealth(c *connection) string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	s, ok := inst.(luchStatser)
	if !ok {
		return ""
	}
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	st, err := s.Stats(ctx)
	if err != nil {
		return ""
	}
	return st.String()
}

// wakeDetector tells a wake from sleep between two looks. Go's monotonic clock counts time
// asleep on Windows (golang/go#35482) but not on Linux, and the wall clock can be set by
// hand, so it uses the system's own count of time suspended where there is one
// (suspendedClock: Windows interrupt time minus unbiased interrupt time, Linux
// CLOCK_BOOTTIME minus CLOCK_MONOTONIC), and besides a jump of the wall clock past the
// monotonic one and a gap far longer than the tick (the process was not run).
type wakeDetector struct {
	last time.Time
	susp time.Duration
	ok   bool
}

const wakeMin = 20 * time.Second

func newWakeDetector(now time.Time, susp time.Duration, ok bool) *wakeDetector {
	return &wakeDetector{last: now, susp: susp, ok: ok}
}

func (w *wakeDetector) observe(now time.Time, susp time.Duration, ok bool, tick time.Duration) bool {
	wall, mono := now.Round(0).Sub(w.last.Round(0)), now.Sub(w.last)
	slept := ok && w.ok && susp-w.susp > wakeMin
	w.last, w.susp, w.ok = now, susp, ok
	return slept || wall-mono > wakeMin || mono > 12*tick
}
