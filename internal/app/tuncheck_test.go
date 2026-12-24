package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/tun"
)

type fakeElev struct {
	g      *recGuard
	closed bool
}

func (f *fakeElev) Guard() tun.Guard { return f.g }
func (f *fakeElev) Close() error     { f.closed = true; return nil }

// TUN up but no traffic through it: everything is rolled back and the reason is shown.
func TestTunCheckRollsBack(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	bin, _ = filepath.Abs(bin)
	elev := &fakeElev{g: &recGuard{}}
	deps := RealDeps()
	build := deps.Build
	// The real TUN inbound would create an adapter on this machine: build the proxy shape.
	deps.Build = func(in BuildInput) ([]byte, error) {
		in.TunName = ""
		in.Settings.Mode = "proxy"
		return build(in)
	}
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	sys := &fakeSys{}
	checked := 0
	a, err := New(Options{DataDir: t.TempDir(), CoreDir: filepath.Dir(bin), Deps: deps, SysProxy: sys,
		OpenElevated:    func(context.Context, tun.Options) (tun.Elevated, error) { return elev, nil },
		IsAdmin:         func() bool { return true },
		TunCheckTimeout: 2 * time.Second,
		TunCheck: func(ctx context.Context, d time.Duration) error {
			checked++
			return errors.New("DNS через TUN не отвечает (таймаут DNS)")
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)
	ss, err := a.ImportText("vless://" + testUUID + "@127.0.0.1:9?type=tcp&security=none&encryption=none#T")
	if err != nil || len(ss) != 1 {
		t.Fatalf("import %v", err)
	}
	s := a.GetSettings()
	s.Mode = "tun"
	_ = a.SaveSettings(s)
	err = a.Connect(ss[0].ID)
	if err == nil || !strings.Contains(err.Error(), "TUN поднялся, но трафик через него не пошёл") || !strings.Contains(err.Error(), "DNS через TUN") {
		t.Fatalf("want rollback error, got %v", err)
	}
	st := a.GetStatus()
	if st.State != model.StateError || st.Step != StepCheck || st.NetBlocked {
		t.Fatalf("status %+v", st)
	}
	if checked != 1 || !elev.closed {
		t.Fatalf("checked %d, elevated session closed %v", checked, elev.closed)
	}
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c != nil {
		t.Fatal("connection kept")
	}
	if set, _, active := sys.counts(); set != 0 || active {
		t.Fatalf("system proxy touched in TUN mode: set %d active %v", set, active)
	}
}
