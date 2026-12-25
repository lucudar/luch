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
// Another network (NetworkID changed to another known network) or a wake from sleep (the
// wall clock moved far more than the monotonic clock between two ticks) starts a new
// generation of connections in luch-core: its outbounds are renewed, so nothing waits on
// connections of the old network, while the TUN adapter, DNS, our filters and the process
// stay. Routing-table noise (the same network, or "unknown" for a moment) does nothing.
// Every 10 minutes the core's counters go to the log.
func (a *App) luchWatch(c *connection) {
	const tick = 5 * time.Second
	t := time.NewTicker(tick)
	defer t.Stop()
	lastNet := a.opt.NetworkID()
	last := time.Now()
	var lastRenew, lastStats time.Time
	lastStats = last
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-t.C:
			wall, mono := now.Round(0).Sub(last.Round(0)), now.Sub(last)
			last = now
			c.mu.Lock()
			inst := c.inst
			c.mu.Unlock()
			r, ok := inst.(luchRenewer)
			if !ok {
				continue
			}
			why := ""
			if wall-mono > 20*time.Second || mono > 12*tick {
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
