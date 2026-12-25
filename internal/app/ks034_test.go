package app

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/tun"
)

// guardSeenCore records whether the kill switch filters were closed when the core started.
type guardSeenCore struct {
	*recCore
	g    *recGuard
	mu   sync.Mutex
	seen []bool
}

func (c *guardSeenCore) Runner() core.Runner { return c }
func (c *guardSeenCore) Start(ctx context.Context, cfg []byte, logf core.LogFunc) (core.Instance, error) {
	c.mu.Lock()
	c.seen = append(c.seen, c.g.Blocked())
	c.mu.Unlock()
	return c.recCore.Start(ctx, cfg, logf)
}

// With the kill switch on in TUN, our own filters close the network before the core starts
// (no moment with routes in the TUN and the switch open) and stay closed for the whole
// session; Disconnect opens them. Off: they are never closed. The core is not asked for
// Xray's "all", and the guard gets no hard permit option any more.
func TestKillSwitchGuardsWholeTunSession(t *testing.T) {
	rc := &recCore{x: xrayForTest(t)}
	g := &recGuard{}
	gc := &guardSeenCore{recCore: rc, g: g}
	elev := &fakeElev{g: g}
	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	a, err := New(Options{DataDir: t.TempDir(), CoreDir: rc.x.Dir, Core: gc, Deps: deps, SysProxy: &fakeSys{},
		OpenElevated:    func(_ context.Context, o tun.Options) (tun.Elevated, error) { return elev, nil },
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
	ss, err := a.ImportText("vless://" + testUUID + "@127.0.0.1:9?type=tcp&security=none&encryption=none#T")
	if err != nil || len(ss) != 1 {
		t.Fatalf("import %v", err)
	}
	for _, ks := range []bool{false, true, false, true} {
		s := a.GetSettings()
		s.Mode, s.KillSwitch = "tun", ks
		if err := a.SaveSettings(s); err != nil {
			t.Fatal(err)
		}
		if err := a.Connect(ss[0].ID); err != nil {
			t.Fatal(err)
		}
		if st := a.GetStatus(); st.State != model.StateOn {
			t.Fatalf("kill switch %v: status %+v", ks, st)
		}
		gc.mu.Lock()
		atStart := gc.seen[len(gc.seen)-1]
		gc.mu.Unlock()
		if atStart != ks {
			t.Fatalf("kill switch %v: filters closed when the core started = %v", ks, atStart)
		}
		time.Sleep(300 * time.Millisecond)
		if g.Blocked() != ks {
			t.Fatalf("kill switch %v: filters closed during the session = %v", ks, g.Blocked())
		}
		if ks && containsAll(rc.last()) {
			t.Fatal(`Xray asked for "all"`)
		}
		if err := a.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if g.Blocked() {
			t.Fatalf("kill switch %v: filters still closed after Disconnect", ks)
		}
	}
}

func containsAll(cfg []byte) bool { return strings.Contains(string(cfg), `"all"`) }
