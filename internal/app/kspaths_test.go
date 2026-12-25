package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/tun"
)

// kElev is one elevated session (its own WFP filters) of the kill-switch path tests.
type kElev struct {
	g      recGuard
	mu     sync.Mutex
	closed bool
}

func (e *kElev) Guard() tun.Guard { return &e.g }
func (e *kElev) Close() error     { e.mu.Lock(); e.closed = true; e.mu.Unlock(); return nil }
func (e *kElev) closing() bool    { e.mu.Lock(); defer e.mu.Unlock(); return e.closed }

// ksWorld: every elevated session opened, the system proxy, and whether the network is
// closed for programs right now (some open session's filters blocked, or the system
// proxy pointing at Luch).
type ksWorld struct {
	mu    sync.Mutex
	elevs []*kElev
	sys   *fakeSys
}

func (w *ksWorld) open(context.Context, tun.Options) (tun.Elevated, error) {
	e := &kElev{}
	w.mu.Lock()
	w.elevs = append(w.elevs, e)
	w.mu.Unlock()
	return e, nil
}

func (w *ksWorld) opened() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.elevs) }

func (w *ksWorld) closedNet() bool {
	w.mu.Lock()
	elevs := append([]*kElev(nil), w.elevs...)
	w.mu.Unlock()
	for _, e := range elevs {
		if !e.closing() && e.g.Blocked() {
			return true
		}
	}
	w.sys.mu.Lock()
	defer w.sys.mu.Unlock()
	return w.sys.active
}

// watch samples closedNet until stop; returns how many samples saw the network open.
func (w *ksWorld) watch() (stop func() int) {
	var open atomic.Int64
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			default:
			}
			if !w.closedNet() {
				open.Add(1)
			}
			time.Sleep(100 * time.Microsecond)
		}
	}()
	return func() int { close(quit); <-done; return int(open.Load()) }
}

func ksApp(t *testing.T) (*App, *ksWorld, *recCore, *atomic.Bool, []model.Server) {
	rc := &recCore{x: xrayForTest(t)}
	w := &ksWorld{sys: &fakeSys{}}
	// Two live local servers: «Авто» checks servers with real traffic before it picks one.
	payload := bytes.Repeat([]byte("luch"), 16384) // 64 KB: a probe that ends at 16 KB counts as frozen
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.Write(payload)
	}))
	t.Cleanup(blob.Close)
	bin := filepath.Join(rc.x.Dir, filepath.Base(os.Getenv("XRAY_BIN")))
	link := func(name string) string {
		port := freePortT(t)
		startServerCore(t, bin, map[string]any{"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
				"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID}}}}},
			"outbounds": []any{freedomTo(blob.Listener.Addr().String())}}, "server-"+name)
		waitPort(t, port)
		return "vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(port) + "?type=tcp&security=none&encryption=none#" + name
	}
	linkA, linkB := link("A"), link("B")
	var tunFail atomic.Bool
	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	a, err := New(Options{DataDir: t.TempDir(), CoreDir: rc.x.Dir, Core: rc, Deps: deps, SysProxy: w.sys,
		Probe:   prober.Options{URL: "http://203.0.113.81/blob", Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000},
		Monitor: time.Hour, MonitorActive: time.Hour,
		OpenElevated:    w.open,
		IsAdmin:         func() bool { return true },
		UsedNets:        func() []netip.Prefix { return nil },
		TunCheckTimeout: time.Second,
		TunCheck: func(context.Context, time.Duration) error {
			if tunFail.Load() {
				return errors.New("no traffic (test)")
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	// The local servers are on loopback: probes must not bind to the physical adapter
	// as they do in a real TUN session.
	a.prober.Bind = func() string { return "" }
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Shutdown(a) })
	ss, err := a.ImportText(linkA + "\n" + linkB)
	if err != nil || len(ss) != 2 {
		t.Fatalf("import %v", err)
	}
	s := a.GetSettings()
	s.Mode, s.KillSwitch = "tun", true
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	return a, w, rc, &tunFail, ss
}

func (r *recCore) starts() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.cfgs) }

func mustOn(t *testing.T, a *App, what string) {
	t.Helper()
	waitFor(t, what, 15*time.Second, func() bool { return a.GetStatus().State == model.StateOn })
}

// With the kill switch on, nothing but «Отключить» opens the network: not a switch between
// «Авто» and a server picked by hand, not a click while the core has exited, is between
// restarts or is frozen, not TUN <-> proxy, not a failed switch or a failed connect after
// it. Every path is sampled continuously; the session's filters are reused where the mode
// stays (one elevated session).
func TestKillSwitchHeldOnEveryPath(t *testing.T) {
	a, w, rc, tunFail, ss := ksApp(t)
	A, B := ss[0].ID, ss[1].ID
	if err := a.Connect(A); err != nil {
		t.Fatal(err)
	}
	mustOn(t, a, "on")
	stop := w.watch()
	step := func(name string, f func()) {
		f()
		if n := w.opened(); n > 1 && name != "after TUN -> proxy -> TUN" && name != "after a failed switch" {
			t.Fatalf("%s: elevated session opened %d times (torn down)", name, n)
		}
	}
	step("manual -> auto", func() {
		if err := a.Connect(""); err != nil {
			t.Fatal(err)
		}
		mustOn(t, a, "auto on")
	})
	step("auto -> manual", func() {
		if err := a.Connect(B); err != nil {
			t.Fatal(err)
		}
		mustOn(t, a, "manual on")
	})
	conn := func() *connection { a.mu.Lock(); defer a.mu.Unlock(); return a.conn }
	step("core exited", func() {
		c := conn()
		c.mu.Lock()
		inst := c.inst
		c.mu.Unlock()
		_ = inst.Stop()
		if err := a.Connect(A); err != nil {
			t.Fatal(err)
		}
		mustOn(t, a, "on after a click with the core exited")
	})
	step("between restarts", func() {
		c := conn()
		c.mu.Lock()
		inst := c.inst
		c.inst = nil
		c.mu.Unlock()
		_ = inst.Stop()
		if err := a.Connect(B); err != nil {
			t.Fatal(err)
		}
		mustOn(t, a, "on after a click between restarts")
	})
	step("frozen core", func() {
		c := conn()
		before := rc.starts()
		c.mu.Lock()
		c.dead = true
		c.mu.Unlock()
		if err := a.Connect(A); err != nil {
			t.Fatal(err)
		}
		mustOn(t, a, "on after a click with the core frozen")
		if rc.starts() == before {
			t.Fatal("frozen core reused: no new process")
		}
	})
	if w.opened() != 1 {
		t.Fatalf("session torn down on a reusable path: %d elevated sessions", w.opened())
	}
	step("after TUN -> proxy -> TUN", func() {
		s := a.GetSettings()
		s.Mode = "proxy"
		if err := a.SaveSettings(s); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "proxy mode on", 15*time.Second, func() bool {
			c := conn()
			return c != nil && c.mode == "proxy" && a.GetStatus().State == model.StateOn
		})
		s.Mode = "tun"
		if err := a.SaveSettings(s); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "TUN mode on", 15*time.Second, func() bool {
			c := conn()
			return c != nil && c.mode == "tun" && a.GetStatus().State == model.StateOn
		})
	})
	step("after a failed switch", func() {
		tunFail.Store(true)
		if err := a.Connect(B); err == nil {
			t.Fatal("switch with no traffic through the TUN succeeded")
		}
		if st := a.GetStatus(); st.State != model.StateError || !st.NetBlocked {
			t.Fatalf("after the failed switch: %+v", st)
		}
		if err := a.Connect(A); err == nil { // a failed connect while the switch is held
			t.Fatal("connect with no traffic through the TUN succeeded")
		}
		tunFail.Store(false)
		if err := a.Connect(A); err != nil {
			t.Fatal(err)
		}
		mustOn(t, a, "on after the failures")
	})
	if n := stop(); n != 0 {
		t.Fatalf("network open in %d samples while the kill switch was on and «Отключить» was not pressed", n)
	}
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if w.closedNet() {
		t.Fatal("«Отключить» left the network closed")
	}
	if a.heldNet() {
		t.Fatal("held kill switch after «Отключить»")
	}
}

// A held kill switch (a failed switch) opens on «Отключить» and when the kill switch is
// turned off, and its status says the network is closed.
func TestHeldKillSwitchReleases(t *testing.T) {
	for _, how := range []string{"disconnect", "setting off"} {
		t.Run(how, func(t *testing.T) {
			a, w, _, tunFail, ss := ksApp(t)
			if err := a.Connect(ss[0].ID); err != nil {
				t.Fatal(err)
			}
			tunFail.Store(true)
			if err := a.Connect(ss[1].ID); err == nil {
				t.Fatal("switch succeeded")
			}
			if !w.closedNet() || !a.heldNet() {
				t.Fatal("failed switch opened the network")
			}
			switch how {
			case "disconnect":
				if err := a.Disconnect(); err != nil {
					t.Fatal(err)
				}
				if st := a.GetStatus(); st.State != model.StateOff || st.NetBlocked {
					t.Fatalf("status after «Отключить»: %+v", st)
				}
			default:
				s := a.GetSettings()
				s.KillSwitch = false
				if err := a.SaveSettings(s); err != nil {
					t.Fatal(err)
				}
			}
			if w.closedNet() || a.heldNet() {
				t.Fatal(fmt.Sprintf("network still closed after %s", how))
			}
		})
	}
}
