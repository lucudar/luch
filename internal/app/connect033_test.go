package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/tun"
)

// connLab: the engine in TUN mode with the real Xray in the proxy shape, a fake elevated
// session and a TUN check given by the test (n = 1-based call number).
type connLab struct {
	a      *App
	calls  atomic.Int32
	mu     sync.Mutex
	logs   []string
	builds []BuildInput
	ids    []string // imported servers
}

func newConnLab(t *testing.T, check func(ctx context.Context, n int32) error, links ...string) *connLab {
	t.Helper()
	xbin := os.Getenv("XRAY_BIN")
	if xbin == "" {
		t.Skip("XRAY_BIN not set")
	}
	xbin, _ = filepath.Abs(xbin)
	l := &connLab{}
	deps := RealDeps()
	build := deps.Build
	deps.Build = func(in BuildInput) ([]byte, error) {
		l.mu.Lock()
		l.builds = append(l.builds, in)
		l.mu.Unlock()
		in.TunName = ""
		in.Settings.Mode = "proxy"
		in.ServerIP, in.ServerIPs = "", nil
		return build(in)
	}
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	a, err := New(Options{DataDir: t.TempDir(), CoreDir: filepath.Dir(xbin), Deps: deps, SysProxy: &fakeSys{},
		OpenElevated: func(context.Context, tun.Options) (tun.Elevated, error) {
			return &fakeElev{g: &recGuard{}}, nil
		},
		IsAdmin:         func() bool { return true },
		TunCheckTimeout: 30 * time.Second,
		TunCheck: func(ctx context.Context, d time.Duration) error {
			return check(ctx, l.calls.Add(1))
		},
		Emit: func(ev string, data any) {
			if s, ok := data.(string); ok && ev == EventLog {
				l.mu.Lock()
				l.logs = append(l.logs, s)
				l.mu.Unlock()
			}
		},
		NetworkID: func() string { return "lab" },
	})
	if err != nil {
		t.Fatal(err)
	}
	l.a = a
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Shutdown(a) })
	if len(links) == 0 {
		links = []string{
			"vless://" + testUUID + "@127.0.0.1:9?type=tcp&security=none&encryption=none#A",
			"vless://" + testUUID + "@127.0.0.1:10?type=tcp&security=none&encryption=none#B",
		}
	}
	for _, link := range links {
		ss, err := a.ImportText(link)
		if err != nil || len(ss) != 1 {
			t.Fatalf("import %v", err)
		}
		l.ids = append(l.ids, ss[0].ID)
	}
	a.warmWG.Wait() // background address searches done before the test sets its resolver
	s := a.GetSettings()
	s.Mode = "tun"
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *connLab) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.logs {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

func (l *connLab) waitCalls(t *testing.T, n int32) {
	t.Helper()
	poll(t, "TUN check called", 10*time.Second, func() bool { return l.calls.Load() >= n })
}

// Mentor's 0.3.2 log: a click on a server while connected saved the server (SaveSettings
// reconnects) and called Connect too; the second waited, then tore the fresh connection down
// and connected again. Now one click gives one connection.
func TestClickOnServerConnectsOnce(t *testing.T) {
	l := newConnLab(t, func(ctx context.Context, n int32) error {
		time.Sleep(400 * time.Millisecond)
		return nil
	})
	a, A, B := l.a, l.ids[0], l.ids[1]
	if err := a.Connect(A); err != nil {
		t.Fatal(err)
	}
	before := l.calls.Load()
	// What Servers.svelte did: pick (SaveSettings with the server) and connect, together.
	s := a.GetSettings()
	s.ServerID = B
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = a.SaveSettings(s) }()
	if err := a.Connect(B); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	time.Sleep(1500 * time.Millisecond) // a queued second connect would show up now
	if got := l.calls.Load() - before; got != 1 {
		t.Fatalf("TUN checks after the click: %d, want 1", got)
	}
	if st := a.GetStatus(); st.State != model.StateOn || st.ServerID != B {
		t.Fatalf("status %+v", st)
	}
	if n := l.count("подключено через"); n != 2 {
		t.Fatalf("connected %d times, want 2 (A, then B once)", n)
	}
	// Connecting again to the server already on restarts nothing.
	if err := a.Connect(B); err != nil {
		t.Fatal(err)
	}
	if got := l.calls.Load() - before; got != 1 {
		t.Fatalf("Connect to the server already on restarted it (%d checks)", got)
	}
}

// A Connect to another server cancels the one in progress at once instead of waiting.
func TestNewConnectCancelsPending(t *testing.T) {
	l := newConnLab(t, func(ctx context.Context, n int32) error {
		if n == 1 {
			<-ctx.Done() // the first connect hangs in its check (a slow first DNS answer)
			return ctx.Err()
		}
		return nil
	})
	a, A, B := l.a, l.ids[0], l.ids[1]
	first := make(chan error, 1)
	go func() { first <- a.Connect(A) }()
	l.waitCalls(t, 1)
	t0 := time.Now()
	if err := a.Connect(B); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 5*time.Second {
		t.Fatalf("second connect waited %v for the first", d)
	}
	select {
	case err := <-first:
		if err != nil {
			t.Fatalf("cancelled connect returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first connect never returned")
	}
	if st := a.GetStatus(); st.State != model.StateOn || st.ServerID != B || st.Error != "" {
		t.Fatalf("status %+v", st)
	}
	if l.count("подключено через") != 1 {
		t.Fatalf("logs: %v", l.logs)
	}
}

// Disconnect while connecting works at once (0.3.2 waited for the connect to finish).
func TestDisconnectDuringConnect(t *testing.T) {
	l := newConnLab(t, func(ctx context.Context, n int32) error {
		<-ctx.Done()
		return ctx.Err()
	})
	a, A := l.a, l.ids[0]
	done := make(chan error, 1)
	go func() { done <- a.Connect(A) }()
	l.waitCalls(t, 1)
	t0 := time.Now()
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 3*time.Second {
		t.Fatalf("Disconnect took %v", d)
	}
	if err := <-done; err != nil {
		t.Fatalf("connect returned %v", err)
	}
	st := a.GetStatus()
	if st.State != model.StateOff || st.NetBlocked || st.Error != "" {
		t.Fatalf("status %+v", st)
	}
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c != nil {
		t.Fatal("connection kept")
	}
	// Two clicks on the same server while it connects: one connection.
	l2 := newConnLab(t, func(ctx context.Context, n int32) error { time.Sleep(300 * time.Millisecond); return nil })
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) { defer wg.Done(); errs[i] = l2.a.Connect(l2.ids[0]) }(i)
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || l2.calls.Load() != 1 || l2.count("подключено через") != 1 {
		t.Fatalf("errs %v, checks %d, logs %v", errs, l2.calls.Load(), l2.logs)
	}
}

// In TUN mode the core gets the server's address found by Luch (cached, again after a failed
// connect and on another network); the log says "by name" and how long, never the address.
func TestServerAddressFoundBeforeTun(t *testing.T) {
	var fail atomic.Bool
	l := newConnLab(t, func(ctx context.Context, n int32) error {
		if fail.Load() {
			return errors.New("DNS через TUN не отвечает (таймаут DNS)")
		}
		return nil
	}, "vless://"+testUUID+"@vpn.luch-lab.example:9?type=tcp&security=none&encryption=none#N",
		"vless://"+testUUID+"@127.0.0.1:10?type=tcp&security=none&encryption=none#IP")
	a := l.a
	var lookups atomic.Int32
	a.resolve.setLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		lookups.Add(1)
		if host != "vpn.luch-lab.example" {
			return nil, &net.DNSError{Err: "no such host", Name: host}
		}
		return []netip.Addr{netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("203.0.113.7")}, nil
	})
	last := func() BuildInput { l.mu.Lock(); defer l.mu.Unlock(); return l.builds[len(l.builds)-1] }
	if err := a.Connect(l.ids[0]); err != nil {
		t.Fatal(err)
	}
	in := last()
	if in.ServerIP != "203.0.113.7" || in.ServerIPs["vpn.luch-lab.example"] != "203.0.113.7" {
		t.Fatalf("core got ServerIP %q %v", in.ServerIP, in.ServerIPs)
	}
	if lookups.Load() != 1 {
		t.Fatalf("lookups %d", lookups.Load())
	}
	if l.count("адрес сервера задан именем: найден") != 1 {
		t.Fatalf("logs: %v", l.logs)
	}
	for _, s := range l.logs {
		if strings.Contains(s, "203.0.113.7") || strings.Contains(s, "luch-lab") {
			t.Fatalf("address in the log: %q", s)
		}
	}
	// Reconnect: from the cache.
	_ = a.Disconnect()
	if err := a.Connect(l.ids[0]); err != nil || lookups.Load() != 1 {
		t.Fatalf("reconnect: %v, lookups %d", err, lookups.Load())
	}
	// A failed connect drops the address: the next one looks it up again.
	_ = a.Disconnect()
	fail.Store(true)
	if err := a.Connect(l.ids[0]); err == nil {
		t.Fatal("want failure")
	}
	fail.Store(false)
	if err := a.Connect(l.ids[0]); err != nil || lookups.Load() != 2 {
		t.Fatalf("after failure: %v, lookups %d", err, lookups.Load())
	}
	// Another network: looked up again.
	_ = a.Disconnect()
	a.opt.NetworkID = func() string { return "other" }
	if err := a.Connect(l.ids[0]); err != nil || lookups.Load() != 3 {
		t.Fatalf("other network: %v, lookups %d", err, lookups.Load())
	}
	// A server given by IP needs no lookup.
	_ = a.Disconnect()
	if err := a.Connect(l.ids[1]); err != nil {
		t.Fatal(err)
	}
	if in := last(); in.ServerIP != "" || l.count("адрес сервера задан IP") != 1 {
		t.Fatalf("IP server: %q, logs %v", in.ServerIP, l.logs)
	}
	// Proxy mode: the name stays (Windows' own resolver serves the core there).
	_ = a.Disconnect()
	s := a.GetSettings()
	s.Mode = "proxy"
	_ = a.SaveSettings(s)
	if err := a.Connect(l.ids[0]); err != nil {
		t.Fatal(err)
	}
	if in := last(); in.ServerIP != "" || in.ServerIPs != nil {
		t.Fatalf("proxy mode got %q %v", in.ServerIP, in.ServerIPs)
	}
}

// dnsServer answers with rcode(name) for each question.
func dnsServer(t *testing.T, rcode func(name string) byte) string {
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
			if n < 13 {
				continue
			}
			var labels []string
			for i := 12; i < n && b[i] != 0; i += int(b[i]) + 1 {
				if i+1+int(b[i]) > n {
					break
				}
				labels = append(labels, string(b[i+1:i+1+int(b[i])]))
			}
			b[2] |= 0x80
			b[3] = 0x80 | rcode(strings.Join(labels, "."))
			_, _ = pc.WriteTo(b[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

// Xray answers SERVFAIL when its own lookup through the server timed out (8 s): that is not
// "DNS works". The next query goes out at once under another name (Xray merges the same name).
func TestDNSAskServfailIsNoAnswer(t *testing.T) {
	var names sync.Map
	srv := dnsServer(t, func(name string) byte {
		names.Store(name, true)
		if name == "example.test" {
			return 2 // SERVFAIL
		}
		return 3 // NXDOMAIN: an answer
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	t0 := time.Now()
	sends, err := dnsAsk(ctx, srv, "example.test", time.Second)
	if err != nil || sends != 2 {
		t.Fatalf("sends %d err %v", sends, err)
	}
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Fatalf("waited %v after SERVFAIL", d)
	}
	other := 0
	names.Range(func(k, _ any) bool {
		if k.(string) != "example.test" && strings.HasSuffix(k.(string), ".example.test") {
			other++
		}
		return true
	})
	if other != 1 {
		t.Fatalf("resend under another name: %d", other)
	}

	always := dnsServer(t, func(string) byte { return 2 })
	ctx2, cancel2 := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel2()
	sends, err = dnsAsk(ctx2, always, "example.test", 200*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("only SERVFAIL: %v", err)
	}
	// One question at once after the first failure, then one per resend: no hot loop.
	if sends > 6 {
		t.Fatalf("a server that always fails was asked %d times in 800 ms", sends)
	}
}
