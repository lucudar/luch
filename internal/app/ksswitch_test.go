package app

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/tun"
)

// A manual switch (click on another server) and a settings change with the kill switch on
// keep our filters closed the whole time and reuse the session (one elevated session, no
// teardown). 0.3.4 tore the connection down first: the filters opened for a moment on every
// manual switch (windows-check corecmp caught packets leaving the physical adapter).
func TestManualSwitchKeepsKillSwitchClosed(t *testing.T) {
	rc := &recCore{x: xrayForTest(t)}
	g := &recGuard{}
	elev := &fakeElev{g: g}
	var opens atomic.Int32
	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	a, err := New(Options{DataDir: t.TempDir(), CoreDir: rc.x.Dir, Core: rc, Deps: deps, SysProxy: &fakeSys{},
		OpenElevated: func(_ context.Context, o tun.Options) (tun.Elevated, error) {
			opens.Add(1)
			return elev, nil
		},
		IsAdmin:         func() bool { return true },
		UsedNets:        func() []netip.Prefix { return nil },
		TunCheckTimeout: 2 * time.Second,
		TunCheck:        func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Shutdown(a) })
	ss, err := a.ImportText("vless://" + testUUID + "@127.0.0.1:9?type=tcp&security=none&encryption=none#A\n" +
		"vless://" + testUUID + "@127.0.0.1:10?type=tcp&security=none&encryption=none#B")
	if err != nil || len(ss) != 2 {
		t.Fatalf("import %v", err)
	}
	s := a.GetSettings()
	s.Mode, s.KillSwitch = "tun", true
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if err := a.Connect(ss[0].ID); err != nil || a.GetStatus().State != model.StateOn {
		t.Fatalf("connect: %v %+v", err, a.GetStatus())
	}
	var opened atomic.Bool
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if !g.Blocked() {
				opened.Store(true)
			}
			time.Sleep(200 * time.Microsecond)
		}
	}()
	for i, id := range []string{ss[1].ID, ss[0].ID, ss[1].ID} {
		if err := a.Connect(id); err != nil {
			t.Fatal(err)
		}
		if st := a.GetStatus(); st.State != model.StateOn || st.ServerID != id {
			t.Fatalf("switch %d: %+v", i, st)
		}
	}
	s = a.GetSettings()
	s.SiteRules = []model.SiteRule{{Value: "example.org", Action: "direct"}}
	starts := rc.starts()
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	// The settings reconnect runs in the background: wait until it has really run (a new
	// core with the new rules, xray.exe) and the connection is on again.
	waitFor(t, "reconnected after the settings change", 10*time.Second, func() bool {
		return rc.starts() > starts && a.GetStatus().State == model.StateOn && strings.Contains(string(rc.last()), "example.org")
	})
	close(stop)
	<-done
	if opened.Load() {
		t.Fatal("kill switch filters opened during a manual switch or a settings change")
	}
	if n := opens.Load(); n != 1 {
		t.Fatalf("elevated session opened %d times: the connection was torn down", n)
	}
	// Turning the kill switch off opens the filters, without a new session.
	s = a.GetSettings()
	s.KillSwitch = false
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "filters open after kill switch off", 10*time.Second, func() bool {
		return !g.Blocked() && a.GetStatus().State == model.StateOn
	})
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
}
