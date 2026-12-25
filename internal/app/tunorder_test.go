package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/tun"
	"luch/internal/xrayconf"
)

// dnsResponder answers every query (silent=false) or none (silent=true) on 127.0.0.1.
func dnsResponder(t *testing.T, silent bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if silent || n < 12 {
				continue
			}
			b[2] |= 0x80 // a response, "no such name" is fine
			b[3] = 0x83
			_, _ = pc.WriteTo(b[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

// The TUN check passes only when every part is seen in the tunnel: here "the tunnel" is
// loopback, so a check that demands the real TUN addresses must say the traffic bypasses it.
func TestTunProbe(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	loop := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	always := func() bool { return true }
	base := tunProbe{adapterUp: always, local: loop, dns: dnsResponder(t, false),
		targets: []tunTarget{{"example.test", srv.URL}}, tls: &tls.Config{RootCAs: pool}}
	ctx := context.Background()

	if err := base.run(ctx, 3*time.Second); err != nil {
		t.Fatalf("all in the tunnel: %v", err)
	}

	bypass := base
	bypass.local = defaultTunNet().prefixes()
	if err := bypass.run(ctx, 1500*time.Millisecond); err == nil || !strings.Contains(err.Error(), "мимо TUN") {
		t.Fatalf("connection from a non-TUN address must fail as a bypass, got %v", err)
	}

	noAdapter := base
	noAdapter.adapterUp = func() bool { return false }
	if err := noAdapter.run(ctx, time.Second); err == nil || !strings.Contains(err.Error(), "адаптер TUN не появился") {
		t.Fatalf("no adapter: %v", err)
	}

	silent := base
	silent.dns = dnsResponder(t, true)
	if err := silent.run(ctx, 1500*time.Millisecond); err == nil || !strings.Contains(err.Error(), "DNS через TUN не отвечает") {
		t.Fatalf("silent TUN DNS: %v", err)
	}

	// The adapter comes up late (as Wintun does, after the core has started): the check
	// waits for it instead of passing over the physical network.
	t0 := time.Now()
	late := base
	late.adapterUp = func() bool { return time.Since(t0) > 700*time.Millisecond }
	if err := late.run(ctx, 4*time.Second); err != nil {
		t.Fatalf("late adapter: %v", err)
	}
	if time.Since(t0) < 700*time.Millisecond {
		t.Fatal("passed before the adapter existed")
	}

	// The default prefixes match what xrayconf gives the adapter, and the DNS peer is inside.
	if p := defaultTunNet().prefixes(); !inPrefixes(netip.MustParseAddr(xrayconf.TunDNS4), p) || !inPrefixes(netip.MustParseAddr(xrayconf.TunDNS6), p) ||
		!inPrefixes(netip.MustParsePrefix(xrayconf.TunAddr4).Addr(), p) {
		t.Fatal("TUN prefixes do not match xrayconf")
	}
}

// orderGuard records Block/Unblock in the same list as the TUN checks.
type orderGuard struct {
	mu  *sync.Mutex
	ev  *[]string
	on  bool
	opt tun.Options
}

func (g *orderGuard) Block() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	*g.ev = append(*g.ev, "block")
	g.on = true
	return nil
}
func (g *orderGuard) Unblock() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	*g.ev = append(*g.ev, "unblock")
	g.on = false
	return nil
}
func (g *orderGuard) Blocked() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.on }

type orderElev struct{ g *orderGuard }

func (e *orderElev) Guard() tun.Guard { return e.g }
func (e *orderElev) Close() error     { return nil }

type tunOrder struct {
	a     *App
	g     *orderGuard
	mu    sync.Mutex
	ev    []string
	fail  atomic.Int32 // fail the check with this call number (1-based); 0 = never
	calls atomic.Int32
}

func (o *tunOrder) events() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.Join(o.ev, ", ")
}
func (o *tunOrder) reset() { o.mu.Lock(); o.ev = nil; o.mu.Unlock() }

// newTunOrder: the engine in TUN mode with the kill switch on, the real Xray (and sing-box,
// if sbin != "") in the proxy shape, a guard and a TUN check that record their order.
func newTunOrder(t *testing.T, xbin, sbin string) *tunOrder {
	t.Helper()
	o := &tunOrder{}
	o.g = &orderGuard{mu: &o.mu, ev: &o.ev}
	deps := RealDeps()
	build := deps.Build
	deps.Build = func(in BuildInput) ([]byte, error) { // no real adapter on this machine
		in.TunName = ""
		in.Settings.Mode = "proxy"
		return build(in)
	}
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	opt := Options{DataDir: t.TempDir(), CoreDir: filepath.Dir(xbin), Deps: deps, SysProxy: &fakeSys{},
		OpenElevated: func(_ context.Context, to tun.Options) (tun.Elevated, error) {
			o.g.opt = to
			return &orderElev{g: o.g}, nil
		},
		IsAdmin:         func() bool { return true },
		TunCheckTimeout: time.Second,
		TunCheck: func(ctx context.Context, d time.Duration) error {
			n := o.calls.Add(1)
			st := o.a.GetStatus()
			o.mu.Lock()
			o.ev = append(o.ev, fmt.Sprintf("check(%s, blocked=%v)", st.State, o.g.on))
			o.mu.Unlock()
			if n == o.fail.Load() {
				return errors.New("DNS через TUN не отвечает (таймаут DNS)")
			}
			return nil
		}}
	if sbin != "" {
		opt.SingBox = &core.SingBox{Dir: filepath.Dir(sbin)}
	}
	a, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	o.a = a
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Shutdown(a) })
	s := a.GetSettings()
	s.Mode = "tun"
	s.KillSwitch = true
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o *tunOrder) conn() *connection {
	o.a.mu.Lock()
	defer o.a.mu.Unlock()
	return o.a.conn
}

// "Connected" never comes before the TUN check, on Connect and on every core restart, and
// with the kill switch the network is not opened before the new adapter carries traffic.
func TestTunCheckOrderXray(t *testing.T) {
	xbin := os.Getenv("XRAY_BIN")
	if xbin == "" {
		t.Skip("XRAY_BIN not set")
	}
	xbin, _ = filepath.Abs(xbin)
	o := newTunOrder(t, xbin, "")
	ss, err := o.a.ImportText("vless://" + testUUID + "@127.0.0.1:9?type=tcp&security=none&encryption=none#X")
	if err != nil || len(ss) != 1 {
		t.Fatalf("import %v", err)
	}
	if err := o.a.Connect(ss[0].ID); err != nil {
		t.Fatal(err)
	}
	// The kill switch is on: our filters close before the core starts, so the check runs
	// under them.
	if got, want := o.events(), "block, check(connecting, blocked=true)"; got != want {
		t.Fatalf("connect: %s, want %s", got, want)
	}
	if st := o.a.GetStatus(); st.State != model.StateOn || st.NetBlocked || !o.g.Blocked() {
		t.Fatalf("status %+v, guard closed %v", st, o.g.Blocked())
	}
	if len(o.g.opt.TunLocal) != 2 || !o.g.opt.TunLocal[0].Contains(netip.MustParseAddr("172.19.0.1")) {
		t.Fatalf("kill switch does not know the TUN addresses: %v", o.g.opt.TunLocal)
	}
	// Restart (switch, crash recovery and fragmentation all go through switchTo).
	for i := 0; i < 3; i++ {
		o.reset()
		if err := o.a.restartSame(o.conn(), "test"); err != nil {
			t.Fatal(err)
		}
		if got := o.events(); !strings.HasPrefix(got, "block") || strings.Contains(got, "unblock") || !strings.Contains(got, "check(switching, blocked=true)") {
			t.Fatalf("restart %d opened the switch or skipped the check: %s", i, got)
		}
		if st := o.a.GetStatus(); st.State != model.StateOn || st.NetBlocked || !o.g.Blocked() {
			t.Fatalf("status %+v, guard closed %v", st, o.g.Blocked())
		}
	}
	// The new adapter does not carry traffic: the switch stays closed, no "connected", the
	// new core is stopped.
	o.reset()
	o.fail.Store(o.calls.Load() + 1)
	err = o.a.restartSame(o.conn(), "test")
	if err == nil || !strings.Contains(err.Error(), "не пропустил трафик") {
		t.Fatalf("want TUN failure, got %v", err)
	}
	if got := o.events(); !strings.HasPrefix(got, "block") || strings.Contains(got, "unblock") || !strings.HasSuffix(got, "check(switching, blocked=true)") {
		t.Fatalf("failed restart: %s", got)
	}
	if st := o.a.GetStatus(); st.State == model.StateOn || !o.g.Blocked() {
		t.Fatalf("after a failed check: status %+v, blocked %v", st, o.g.Blocked())
	}
	c := o.conn()
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	if inst != nil {
		t.Fatal("core left running after the failed TUN check")
	}
	_ = o.a.Disconnect()
	if o.g.Blocked() {
		t.Fatal("disconnect must open the network")
	}
}

// A sing-box session with the kill switch: our filters close the network before the core
// starts (0.3.0 left it open until a server switch, 0.3.3 until after the first TUN check),
// the tunnel is checked under them, and a restart never opens them in between.
func TestTunCheckOrderSingBoxKillSwitch(t *testing.T) {
	xbin, sbin := os.Getenv("XRAY_BIN"), os.Getenv("SINGBOX_BIN")
	if xbin == "" || sbin == "" {
		t.Skip("XRAY_BIN and SINGBOX_BIN needed")
	}
	xbin, _ = filepath.Abs(xbin)
	sbin, _ = filepath.Abs(sbin)
	o := newTunOrder(t, xbin, sbin)
	ss, err := o.a.ImportText("anytls://check-pass@127.0.0.1:9?sni=localhost&insecure=1#S")
	if err != nil || len(ss) != 1 || ss[0].Core != model.CoreSingbox {
		t.Fatalf("import %v %+v", err, ss)
	}
	if err := o.a.Connect(ss[0].ID); err != nil {
		t.Fatal(err)
	}
	if got, want := o.events(), "block, check(connecting, blocked=true)"; got != want {
		t.Fatalf("connect: %s, want %s", got, want)
	}
	if st := o.a.GetStatus(); st.State != model.StateOn || st.NetBlocked || !o.g.Blocked() {
		t.Fatalf("status %+v, guard closed %v", st, o.g.Blocked())
	}
	o.reset()
	if err := o.a.restartSame(o.conn(), "test"); err != nil {
		t.Fatal(err)
	}
	if got := o.events(); strings.Contains(got, "unblock") || !strings.Contains(got, "check(switching, blocked=true)") {
		t.Fatalf("restart opened the switch or skipped the check: %s", got)
	}
	if !o.g.Blocked() || o.a.GetStatus().State != model.StateOn {
		t.Fatalf("after restart: guard closed %v, status %+v", o.g.Blocked(), o.a.GetStatus())
	}
	// Kill switch off: no filters of ours at all.
	_ = o.a.Disconnect()
	s := o.a.GetSettings()
	s.KillSwitch = false
	_ = o.a.SaveSettings(s)
	o.reset()
	if err := o.a.Connect(ss[0].ID); err != nil {
		t.Fatal(err)
	}
	if got, want := o.events(), "check(connecting, blocked=false)"; got != want {
		t.Fatalf("connect without kill switch: %s, want %s", got, want)
	}
	_ = o.a.Disconnect()
}
