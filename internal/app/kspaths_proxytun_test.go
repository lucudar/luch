package app

import (
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
)

// Proxy -> TUN with the kill switch on: the new TUN session's filters are closed before the
// proxy-mode core stops (and the system proxy stops holding programs), not after it.
// windows-check kspaths saw a TCP and a UDP packet leave the physical adapter in that gap.
func TestProxyToTunClosesBeforeProxyGoes(t *testing.T) {
	a, w, rc, _, ss := ksApp(t)
	s := a.GetSettings()
	s.Mode = "proxy"
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if err := a.Connect(ss[0].ID); err != nil {
		t.Fatal(err)
	}
	conn := func() *connection { a.mu.Lock(); defer a.mu.Unlock(); return a.conn }
	waitFor(t, "proxy mode on", 15*time.Second, func() bool {
		c := conn()
		return c != nil && c.mode == "proxy" && a.GetStatus().State == model.StateOn
	})
	wfpClosed := func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		for _, e := range w.elevs {
			if !e.closing() && e.g.Blocked() {
				return true
			}
		}
		return false
	}
	var stops, openAtStop atomic.Int64
	rc.mu.Lock()
	rc.onStop = func() {
		stops.Add(1)
		if !wfpClosed() {
			openAtStop.Add(1)
		}
	}
	rc.mu.Unlock()
	// The proxy-mode core was started before the hook: wrap it now.
	c := conn()
	c.mu.Lock()
	c.inst = &hookInst{Instance: c.inst, hook: rc.onStop}
	c.mu.Unlock()

	s.Mode = "tun"
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "TUN mode on", 15*time.Second, func() bool {
		c := conn()
		return c != nil && c.mode == "tun" && a.GetStatus().State == model.StateOn
	})
	if stops.Load() == 0 {
		t.Fatal("the proxy-mode core was not stopped")
	}
	if n := openAtStop.Load(); n != 0 {
		t.Fatalf("proxy -> TUN: the proxy-mode core stopped %d time(s) while no TUN filter held the network", n)
	}
	if !wfpClosed() {
		t.Fatal("TUN with the kill switch on: filters not closed")
	}
	if w.opened() != 1 {
		t.Fatalf("elevated sessions opened: %d, want 1 (the one opened before the proxy went)", w.opened())
	}
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if w.closedNet() {
		t.Fatal("«Отключить» left the network closed")
	}
}
