package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/tun"
	"luch/internal/xrayconf"
)

func pfx(s ...string) []netip.Prefix { return mustPrefixes(s...) }

// The TUN subnet avoids networks and routes of the computer (the runner that broke 0.3.2's
// TUN had Hyper-V "vEthernet (nat)" on 172.19.0.1/20).
func TestPickTunNet(t *testing.T) {
	cases := []struct {
		name       string
		used       []netip.Prefix
		want4      string
		want6      string
		whyContain string
	}{
		{"free", nil, "172.19.0.1/30", "fdfe:dcba:9876::1/126", ""},
		{"ordinary home LAN", pfx("192.168.1.23/24", "10.1.0.66/20", "fe80::1/64", "2a01:db8::5/64"), "172.19.0.1/30", "fdfe:dcba:9876::1/126", ""},
		{"Hyper-V NAT on 172.19.0.1/20", pfx("172.19.0.1/20"), "10.215.73.1/30", "fdfe:dcba:9876::1/126", "172.19.0.0/30 занята (в системе есть 172.19.0.0/20)"},
		{"another sing-box client's TUN", pfx("172.19.0.1/30", "fdfe:dcba:9876::1/126"), "10.215.73.1/30", "fd7c:3a1e:5b20::1/126", "fdfe:dcba:9876::/126 занята"},
		{"only a route, no address", pfx("172.16.0.0/12"), "10.215.73.1/30", "fdfe:dcba:9876::1/126", "172.16.0.0/12"},
		{"two taken", pfx("172.19.0.0/16", "10.215.0.0/16"), "172.29.213.1/30", "fdfe:dcba:9876::1/126", ""},
		{"default routes and wide splits are not conflicts", pfx("0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/8", "::/0", "::/1", "8000::/1", "fc00::/7"), "172.19.0.1/30", "fdfe:dcba:9876::1/126", ""},
		{"loopback, link-local, multicast", pfx("127.0.0.1/8", "169.254.10.1/16", "224.0.0.0/4", "fe80::/64", "ff00::/8"), "172.19.0.1/30", "fdfe:dcba:9876::1/126", ""},
		{"v4-mapped address", []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr("::ffff:172.19.0.1"), 20)}, "10.215.73.1/30", "fdfe:dcba:9876::1/126", "172.19.0.0/20"},
		{"everything taken", pfx("172.16.0.0/12", "10.215.0.0/16", "10.97.0.0/16", "192.168.211.0/24"), "172.19.0.1/30", "fdfe:dcba:9876::1/126", "все подсети для TUN заняты"},
	}
	for _, c := range cases {
		got, why := pickTunNet(c.used)
		if got.addr4.String() != c.want4 || got.addr6.String() != c.want6 {
			t.Errorf("%s: got %s %s, want %s %s (why %v)", c.name, got.addr4, got.addr6, c.want4, c.want6, why)
		}
		if c.whyContain != "" && !strings.Contains(strings.Join(why, "; "), c.whyContain) {
			t.Errorf("%s: why %q lacks %q", c.name, why, c.whyContain)
		}
		if c.whyContain == "" && c.name != "two taken" && len(why) != 0 {
			t.Errorf("%s: unexpected why %v", c.name, why)
		}
		if !got.prefixes()[0].Contains(got.dns4()) || !got.prefixes()[1].Contains(got.dns6()) || got.dns4() == got.addr4.Addr() {
			t.Errorf("%s: DNS peer %s/%s outside %v", c.name, got.dns4(), got.dns6(), got.prefixes())
		}
	}
	// Every candidate is a private range the Redactor leaves alone, and no two overlap.
	all := append(append([]netip.Prefix{}, TunCandidates4...), TunCandidates6...)
	for i, p := range all {
		if !p.Addr().IsPrivate() || p != p.Masked() {
			t.Errorf("candidate %s is not a private block", p)
		}
		for _, q := range all[i+1:] {
			if p.Overlaps(q) {
				t.Errorf("candidates %s and %s overlap", p, q)
			}
		}
	}
	if d := defaultTunNet(); d.addr4.String() != xrayconf.TunAddr4 || d.addr6.String() != xrayconf.TunAddr6 || d.dns4().String() != xrayconf.TunDNS4 || d.dns6().String() != xrayconf.TunDNS6 {
		t.Fatalf("default %v differs from xrayconf's", d)
	}
}

// Only the tun inbound's gateway and dns change; the same address in a person's rule stays.
func TestWithTunNet(t *testing.T) {
	servers, err := RealDeps().Parse("vless://" + testUUID + "@127.0.0.1:9?type=tcp&security=none&encryption=none#T")
	if err != nil || len(servers) != 1 {
		t.Fatalf("parse %v", err)
	}
	st := model.Settings{Mode: "tun", SiteRules: []model.SiteRule{{Value: "172.19.0.2", Action: "direct"}}}
	in := xrayconf.Input{Server: servers[0], Settings: st, SocksPort: 10808, HTTPPort: 10809, APIPort: 10810, User: "u", Pass: "p", TunName: "Luch"}
	cfg, err := xrayconf.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	tn, _ := pickTunNet(pfx("172.19.0.1/20", "fdfe:dcba:9876::1/64"))
	out, err := withTunNet(cfg, tn)
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	_ = json.Unmarshal(cfg, &before)
	if err := json.Unmarshal(out, &after); err != nil {
		t.Fatal(err)
	}
	var tunIn map[string]any
	for _, i := range after["inbounds"].([]any) {
		if m := i.(map[string]any); m["protocol"] == "tun" {
			tunIn = m
		}
	}
	set := tunIn["settings"].(map[string]any)
	if g := set["gateway"].([]any); g[0] != "10.215.73.1/30" || g[1] != "fd7c:3a1e:5b20::1/126" {
		t.Fatalf("gateway %v", g)
	}
	if d := set["dns"].([]any); d[0] != "10.215.73.2" || d[1] != "fd7c:3a1e:5b20::2" {
		t.Fatalf("dns %v", d)
	}
	if !reflect.DeepEqual(before["routing"], after["routing"]) || !reflect.DeepEqual(before["outbounds"], after["outbounds"]) || !reflect.DeepEqual(before["dns"], after["dns"]) {
		t.Fatal("withTunNet changed more than the tun inbound")
	}
	if !bytes.Contains(out, []byte(`"172.19.0.2"`)) {
		t.Fatal("the person's rule with 172.19.0.2 was rewritten")
	}
	delete(set, "gateway")
	delete(set, "dns")
	bset := tunInbound(before)["settings"].(map[string]any)
	delete(bset, "gateway")
	delete(bset, "dns")
	if !reflect.DeepEqual(before["inbounds"], after["inbounds"]) {
		t.Fatal("other inbound fields changed")
	}
	// Big numbers survive (UseNumber), and configs without a tun inbound or not JSON pass as they are.
	if o, _ := withTunNet([]byte(`{"inbounds":[{"protocol":"socks","port":10808}],"x":12345678901234567890}`), tn); !bytes.Equal(o, []byte(`{"inbounds":[{"protocol":"socks","port":10808}],"x":12345678901234567890}`)) {
		t.Fatalf("proxy config changed: %s", o)
	}
	if o, _ := withTunNet([]byte("not json"), tn); string(o) != "not json" {
		t.Fatal("non-JSON changed")
	}
	if o, err := withTunNet([]byte(`{"inbounds":[{"protocol":"tun","x":12345678901234567890,"settings":{}}]}`), tn); err != nil || !bytes.Contains(o, []byte("12345678901234567890")) {
		t.Fatalf("number lost: %s %v", o, err)
	}
}

func tunInbound(m map[string]any) map[string]any {
	for _, i := range m["inbounds"].([]any) {
		if m := i.(map[string]any); m["protocol"] == "tun" {
			return m
		}
	}
	return nil
}

// recCore runs the real Xray, but records the config the engine gives it and starts it
// without the tun inbound (no adapter on this machine). dieAfter > 0: the instance reports
// an exit with dieErr that long after starting, as Xray does when the adapter's address is
// taken ("Failed to start ... unable to set ips").
type recCore struct {
	x        *core.Xray
	mu       sync.Mutex
	cfgs     [][]byte
	dieAfter time.Duration
	dieErr   error
	onStop   func() // called when an instance is stopped (before it stops)
}

type hookInst struct {
	core.Instance
	hook func()
}

func (h *hookInst) Stop() error { h.hook(); return h.Instance.Stop() }

func (r *recCore) Name() string                                { return "xray" }
func (r *recCore) Version(ctx context.Context) (string, error) { return r.x.Version(ctx) }
func (r *recCore) Test(ctx context.Context, cfg []byte) error  { return r.x.Test(ctx, stripTun(cfg)) }
func (r *recCore) Runner() core.Runner                         { return r }
func (r *recCore) last() []byte                                { r.mu.Lock(); defer r.mu.Unlock(); return r.cfgs[len(r.cfgs)-1] }
func (r *recCore) Start(ctx context.Context, cfg []byte, logf core.LogFunc) (core.Instance, error) {
	r.mu.Lock()
	r.cfgs = append(r.cfgs, cfg)
	r.mu.Unlock()
	inst, err := r.x.Runner().Start(ctx, stripTun(cfg), logf)
	r.mu.Lock()
	hook := r.onStop
	r.mu.Unlock()
	if err == nil && hook != nil {
		inst = &hookInst{Instance: inst, hook: hook}
	}
	if err != nil || r.dieAfter == 0 {
		return inst, err
	}
	d := &dyingInst{Instance: inst, done: make(chan struct{}), err: r.dieErr}
	time.AfterFunc(r.dieAfter, func() { _ = inst.Stop(); close(d.done) })
	return d, nil
}

type dyingInst struct {
	core.Instance
	done chan struct{}
	err  error
}

func (d *dyingInst) Done() <-chan struct{} { return d.done }
func (d *dyingInst) Err() error            { return d.err }

func stripTun(cfg []byte) []byte {
	var m map[string]any
	if json.Unmarshal(cfg, &m) != nil {
		return cfg
	}
	ins, _ := m["inbounds"].([]any)
	var keep []any
	for _, i := range ins {
		if ib, _ := i.(map[string]any); ib["protocol"] != "tun" {
			keep = append(keep, i)
		}
	}
	m["inbounds"] = keep
	b, _ := json.Marshal(m)
	return b
}

func newSubnetApp(t *testing.T, rc *recCore, used []netip.Prefix, check func(context.Context, time.Duration) error, timeout time.Duration) (*App, *tun.Options, *fakeElev, string) {
	t.Helper()
	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	elev := &fakeElev{g: &recGuard{}}
	var got tun.Options
	a, err := New(Options{DataDir: t.TempDir(), CoreDir: rc.x.Dir, Core: rc, Deps: deps, SysProxy: &fakeSys{},
		OpenElevated:    func(_ context.Context, o tun.Options) (tun.Elevated, error) { got = o; return elev, nil },
		IsAdmin:         func() bool { return true },
		UsedNets:        func() []netip.Prefix { return used },
		TunCheckTimeout: timeout,
		TunCheck:        check})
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
	s := a.GetSettings()
	s.Mode = "tun"
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	return a, &got, elev, ss[0].ID
}

func xrayForTest(t *testing.T) *core.Xray {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	bin, _ = filepath.Abs(bin)
	return &core.Xray{Dir: filepath.Dir(bin)}
}

// With 172.19.0.1 taken, the subnet that reaches the core's tun inbound, the kill switch
// filters and the TUN check is a free one, and the log says why.
func TestTunSubnetAvoidsTakenNetwork(t *testing.T) {
	rc := &recCore{x: xrayForTest(t)}
	var seen tunNet
	var a *App
	a, opts, _, id := newSubnetApp(t, rc, pfx("172.19.0.1/20"), func(context.Context, time.Duration) error {
		seen = a.curTun()
		return nil
	}, 2*time.Second)
	if err := a.Connect(id); err != nil {
		t.Fatal(err)
	}
	if st := a.GetStatus(); st.State != model.StateOn {
		t.Fatalf("status %+v", st)
	}
	var m map[string]any
	if err := json.Unmarshal(rc.last(), &m); err != nil {
		t.Fatal(err)
	}
	set := tunInbound(m)["settings"].(map[string]any)
	if g := set["gateway"].([]any); g[0] != "10.215.73.1/30" || g[1] != "fdfe:dcba:9876::1/126" {
		t.Fatalf("core got gateway %v", g)
	}
	if d := set["dns"].([]any); d[0] != "10.215.73.2" {
		t.Fatalf("core got dns %v", d)
	}
	if len(opts.TunLocal) != 2 || opts.TunLocal[0] != netip.MustParsePrefix("10.215.73.0/30") {
		t.Fatalf("kill switch got %v", opts.TunLocal)
	}
	if seen.addr4.String() != "10.215.73.1/30" {
		t.Fatalf("TUN check used %v", seen)
	}
	logs := strings.Join(a.logs.last(200), "\n")
	if !strings.Contains(logs, "172.19.0.0/30 занята (в системе есть 172.19.0.0/20)") || !strings.Contains(logs, "адрес адаптера 10.215.73.1") {
		t.Fatalf("log does not say which subnet and why:\n%s", logs)
	}
	// A restart within the connection keeps the subnet the filters know.
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if err := a.restartSame(c, "test"); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(rc.last(), &m)
	if g := tunInbound(m)["settings"].(map[string]any)["gateway"].([]any); g[0] != "10.215.73.1/30" {
		t.Fatalf("restart moved the subnet: %v", g)
	}
	_ = a.Disconnect()
	// Next connect on a free computer: back to the first subnet.
	a.opt.UsedNets = func() []netip.Prefix { return nil }
	if err := a.Connect(id); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(rc.last(), &m)
	if g := tunInbound(m)["settings"].(map[string]any)["gateway"].([]any); g[0] != "172.19.0.1/30" {
		t.Fatalf("free computer: %v", g)
	}
}

// The core stops while the TUN is checked (Xray: "Failed to start ... unable to set ips"):
// Luch says so at once, with the core's words, instead of waiting out the check and
// blaming a missing adapter.
func TestTunCheckStopsWhenCoreDies(t *testing.T) {
	why := errors.New("exit status 0xffffffff: Failed to start: proxy/tun: unable to set ips > The object already exists.")
	rc := &recCore{x: xrayForTest(t), dieAfter: 300 * time.Millisecond, dieErr: why}
	a, _, elev, id := newSubnetApp(t, rc, nil, func(ctx context.Context, d time.Duration) error {
		select { // like the real check: no adapter, wait until the deadline
		case <-ctx.Done():
			return errors.New("адаптер TUN не появился или не получил адрес")
		case <-time.After(d):
			return errors.New("адаптер TUN не появился или не получил адрес")
		}
	}, 10*time.Second)
	t0 := time.Now()
	err := a.Connect(id)
	took := time.Since(t0)
	if err == nil || !strings.Contains(err.Error(), "The object already exists") || strings.Contains(err.Error(), "адаптер TUN не появился") || strings.Contains(err.Error(), "за 10 с") {
		t.Fatalf("want the core's reason, got %v", err)
	}
	if took > 5*time.Second {
		t.Fatalf("waited %v for a core that had stopped", took)
	}
	st := a.GetStatus()
	if st.State != model.StateError || st.Step != StepCore || !strings.Contains(st.Error, "The object already exists") || st.NetBlocked {
		t.Fatalf("status %+v", st)
	}
	if !elev.closed {
		t.Fatal("elevated session (filters, adapter) not closed")
	}
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c != nil {
		t.Fatal("connection kept")
	}
}
