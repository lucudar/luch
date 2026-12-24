package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
)

func (l *connLab) clicks() uint64 {
	l.a.pendMu.Lock()
	defer l.a.pendMu.Unlock()
	return l.a.clicks
}

// Connect A, Disconnect, Connect A at once (the Disconnect still waiting for connectMu): the
// last click wins, the VPN ends up on, and the core starts once after the cancel. Before,
// the second Connect joined the cancelled attempt and returned nil with the VPN off.
func TestReconnectAfterDisconnectWins(t *testing.T) {
	l := newConnLab(t, func(ctx context.Context, n int32) error {
		if n == 1 {
			<-ctx.Done() // the first attempt hangs in its TUN check
			return ctx.Err()
		}
		return nil
	})
	a, A := l.a, l.ids[0]
	first := make(chan error, 1)
	go func() { first <- a.Connect(A) }()
	l.waitCalls(t, 1)
	base := l.clicks()
	off := make(chan error, 1)
	go func() { off <- a.Disconnect() }()
	poll(t, "Disconnect registered", 5*time.Second, func() bool { return l.clicks() == base+1 })
	if err := a.Connect(A); err != nil {
		t.Fatal(err)
	}
	if err := <-off; err != nil {
		t.Fatal(err)
	}
	if err := <-first; err != nil {
		t.Fatalf("cancelled connect returned %v", err)
	}
	time.Sleep(time.Second) // a late teardown would show up now
	if st := a.GetStatus(); st.State != model.StateOn || st.ServerID != A || st.Error != "" {
		t.Fatalf("status %+v", st)
	}
	if got := l.calls.Load(); got != 2 {
		t.Fatalf("TUN checks %d, want 2 (the cancelled one and one after it)", got)
	}
	if n := l.count("подключено через"); n != 1 {
		t.Fatalf("connected %d times", n)
	}
	// And sequentially: Connect A, Disconnect returns, Connect A again.
	_ = a.Disconnect()
	l2 := newConnLab(t, func(ctx context.Context, n int32) error {
		if n == 1 {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	go func() { _ = l2.a.Connect(l2.ids[0]) }()
	l2.waitCalls(t, 1)
	if err := l2.a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if err := l2.a.Connect(l2.ids[0]); err != nil {
		t.Fatal(err)
	}
	if st := l2.a.GetStatus(); st.State != model.StateOn || st.ServerID != l2.ids[0] {
		t.Fatalf("sequential: status %+v", st)
	}
}

// Connect A, Connect B, Disconnect: off, nothing left running.
func TestConnectConnectDisconnectEndsOff(t *testing.T) {
	l := newConnLab(t, func(ctx context.Context, n int32) error {
		<-ctx.Done()
		return ctx.Err()
	})
	a, A, B := l.a, l.ids[0], l.ids[1]
	errs := make(chan error, 2)
	go func() { errs <- a.Connect(A) }()
	l.waitCalls(t, 1)
	go func() { errs <- a.Connect(B) }()
	poll(t, "second Connect registered", 5*time.Second, func() bool {
		a.pendMu.Lock()
		defer a.pendMu.Unlock()
		return a.pend != nil && a.pend.serverID == B
	})
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatalf("connect returned %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("connect never returned")
		}
	}
	time.Sleep(500 * time.Millisecond)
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
}

// deadDNS blocks until the lookup's deadline, as a DNS server that never answers.
func deadDNS(ctx context.Context, host string) ([]netip.Addr, error) {
	<-ctx.Done()
	return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
}

// The address cache keeps an old address as a fallback: after 31 minutes and after a failed
// connection the name is looked up again first, and when DNS does not answer (frozen tunnel,
// the kill switch closed port 53) the old address is used. Only another network drops it.
// sing-box takes its address through resolver.lookup (startSingbox), Xray through serverIPs.
func TestResolverKeepsStaleAddress(t *testing.T) {
	var r resolver
	r.network("n1")
	var dead atomic.Bool
	var asked atomic.Int32
	r.setLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked.Add(1)
		if dead.Load() {
			return deadDNS(ctx, host)
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
	})
	ctx := context.Background()
	if ip, err := r.lookup(ctx, "vpn.luch-lab.example"); err != nil || ip != "203.0.113.5" {
		t.Fatalf("first: %q %v", ip, err)
	}
	// 31 minutes later, DNS dead: the old address, after at most staleLookup.
	r.mu.Lock()
	v := r.cache["vpn.luch-lab.example"]
	v.at = time.Now().Add(-31 * time.Minute)
	r.cache["vpn.luch-lab.example"] = v
	r.mu.Unlock()
	dead.Store(true)
	t0 := time.Now()
	got, cached, err := r.lookupInfo(ctx, "vpn.luch-lab.example")
	if err != nil || got.ip != "203.0.113.5" || !cached || !got.stale {
		t.Fatalf("after 31 min: %+v %v %v", got, cached, err)
	}
	if d := time.Since(t0); d > staleLookup+time.Second {
		t.Fatalf("stale fallback took %v", d)
	}
	// Asked again at once (serverIPs right after warmServers): the old address without a
	// second wait.
	t0 = time.Now()
	if got, _, err := r.lookupInfo(ctx, "vpn.luch-lab.example"); err != nil || !got.stale || time.Since(t0) > 200*time.Millisecond {
		t.Fatalf("second ask: %+v %v %v", got, err, time.Since(t0))
	}
	// DNS works again (later than staleRetry): a fresh address replaces it.
	r.mu.Lock()
	v = r.cache["vpn.luch-lab.example"]
	v.retried = time.Now().Add(-staleRetry - time.Second)
	r.cache["vpn.luch-lab.example"] = v
	r.mu.Unlock()
	dead.Store(false)
	if got, cached, err := r.lookupInfo(ctx, "vpn.luch-lab.example"); err != nil || cached || got.stale {
		t.Fatalf("refresh: %+v %v %v", got, cached, err)
	}
	// After a failed connection: looked up again, the old one used when DNS is dead.
	r.forget("vpn.luch-lab.example")
	dead.Store(true)
	n := asked.Load()
	if ip, err := r.lookup(ctx, "vpn.luch-lab.example"); err != nil || ip != "203.0.113.5" || asked.Load() != n+1 {
		t.Fatalf("after failure: %q %v asked %d", ip, err, asked.Load()-n)
	}
	// Another network: dropped.
	r.network("n2")
	if _, err := r.lookup(ctx, "vpn.luch-lab.example"); err == nil {
		t.Fatal("another network kept the address")
	}
}

// The same through the engine for an Xray server in TUN mode: a switch 31 minutes later and
// one after a failed connection, both with DNS not answering, still give the core the IP.
func TestEngineUsesStaleAddressWhenDNSDead(t *testing.T) {
	var fail atomic.Bool
	l := newConnLab(t, func(ctx context.Context, n int32) error {
		if fail.Load() {
			return errors.New("DNS через TUN не отвечает (таймаут DNS)")
		}
		return nil
	}, "vless://"+testUUID+"@vpn.luch-lab.example:9?type=tcp&security=none&encryption=none#N")
	a := l.a
	var dead atomic.Bool
	a.resolve.setLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		if dead.Load() {
			return deadDNS(ctx, host)
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	})
	last := func() BuildInput { l.mu.Lock(); defer l.mu.Unlock(); return l.builds[len(l.builds)-1] }
	if err := a.Connect(l.ids[0]); err != nil || last().ServerIP != "203.0.113.7" {
		t.Fatalf("first: %v %q", err, last().ServerIP)
	}
	_ = a.Disconnect()
	a.resolve.mu.Lock()
	for h, v := range a.resolve.cache {
		v.at = time.Now().Add(-31 * time.Minute)
		a.resolve.cache[h] = v
	}
	a.resolve.mu.Unlock()
	dead.Store(true)
	t0 := time.Now()
	if err := a.Connect(l.ids[0]); err != nil {
		t.Fatal(err)
	}
	if in := last(); in.ServerIP != "203.0.113.7" || in.ServerIPs["vpn.luch-lab.example"] != "203.0.113.7" {
		t.Fatalf("31 min later, DNS dead: %q %v", in.ServerIP, in.ServerIPs)
	}
	if d := time.Since(t0); d > 8*time.Second {
		t.Fatalf("connect took %v", d)
	}
	if l.count("беру прежний адрес") == 0 {
		t.Fatalf("logs %v", l.logs)
	}
	_ = a.Disconnect()
	fail.Store(true)
	if err := a.Connect(l.ids[0]); err == nil {
		t.Fatal("want failure")
	}
	fail.Store(false)
	if err := a.Connect(l.ids[0]); err != nil || last().ServerIP != "203.0.113.7" {
		t.Fatalf("after failure, DNS dead: %v %q", err, last().ServerIP)
	}
}

// Connect waits only for the chosen server's name; a long subscription (45 names, each one
// second behind a dead first DNS server) is looked up in the background.
func TestWarmWaitsOnlyForChosenServer(t *testing.T) {
	a, err := New(Options{DataDir: t.TempDir(), Deps: RealDeps(), SysProxy: &fakeSys{}, NetworkID: func() string { return "lab" }})
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	a.resolve.setLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked.Add(1)
		if !strings.HasPrefix(host, "chosen.") {
			select { // every other name waits on the dead first DNS server
			case <-time.After(time.Second):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.8")}, nil
	})
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Shutdown(a) })
	var lines []string
	for i := 0; i < 45; i++ {
		lines = append(lines, fmt.Sprintf("vless://%s@s%02d.luch-lab.example:443?type=tcp&security=none&encryption=none#S%02d", testUUID, i, i))
	}
	if _, err := a.ImportText(strings.Join(lines, "\n")); err != nil {
		t.Fatal(err)
	}
	ss, err := a.ImportText("vless://" + testUUID + "@chosen.luch-lab.example:443?type=tcp&security=none&encryption=none#C")
	if err != nil || len(ss) != 1 {
		t.Fatal(err)
	}
	t0 := time.Now()
	a.warmServers(context.Background(), ss[0].ID)
	if d := time.Since(t0); d > 700*time.Millisecond {
		t.Fatalf("connect waited %v for other servers' names", d)
	}
	if _, fresh, _ := a.resolve.get("chosen.luch-lab.example"); !fresh {
		t.Fatal("chosen server not found")
	}
	a.warmWG.Wait()
	for i := 0; i < 45; i++ {
		if _, fresh, _ := a.resolve.get(fmt.Sprintf("s%02d.luch-lab.example", i)); !fresh {
			t.Fatalf("s%02d not found in the background", i)
		}
	}
	// Auto: at most 3 candidates are waited for (all already cached here: instant).
	t0 = time.Now()
	a.warmServers(context.Background(), "")
	if d := time.Since(t0); d > 700*time.Millisecond {
		t.Fatalf("auto waited %v", d)
	}
}
