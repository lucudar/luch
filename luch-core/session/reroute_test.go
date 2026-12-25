package session

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func cut(t *testing.T, c net.Conn, what string) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatalf("%s: still open", what)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("%s: not closed within 3 s", what)
	}
}

// A rule change that sends a live direct connection through the VPN closes it (it must
// not keep going past the VPN); a connection whose route stays keeps running; a new
// connection to the same target takes the new route.
func TestApplyClosesFlowsWhoseRouteChanged(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	d, err := dialVia(f.in, f.direct.port())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	x, err := dialVia(f.in, f.target.port())
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := echoOnce(d, "d1"); err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(x, "x1"); err != nil {
		t.Fatal(err)
	}
	before, viaA := Stats().Rerouted, f.a.count.Load()
	o := f.opts(f.a)
	o.noDirect = true // the direct port now goes through "proxy"
	res, err := s.Apply(config(o), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Replaced) != 0 {
		t.Fatalf("only the rules changed, replaced %v", res.Replaced)
	}
	cut(t, d, "direct connection after its rule became «through the VPN»")
	if err := echoOnce(x, "x2"); err != nil {
		t.Fatalf("connection whose route did not change was cut: %v", err)
	}
	s.recheck.Wait()
	if got := Stats().Rerouted - before; got != 1 {
		t.Fatalf("rerouted counter %d, want 1", got)
	}
	n, err := dialVia(f.in, f.direct.port())
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := echoOnce(n, "n"); err != nil {
		t.Fatal(err)
	}
	if f.a.count.Load() != viaA+1 {
		t.Fatalf("new connection did not go through the server: A %d -> %d", viaA, f.a.count.Load())
	}

	// And to "block": the connection through the server to that port is closed too.
	o.blockPort = f.direct.port()
	if _, err := s.Apply(config(o), ""); err != nil {
		t.Fatal(err)
	}
	cut(t, n, "connection after its rule became «block»")
	if err := echoOnce(x, "x3"); err != nil {
		t.Fatalf("unrelated connection cut: %v", err)
	}
}

// A rules reload that fails after new outbounds were installed takes them out again (no
// orphaned handlers) and leaves the old config running.
func TestApplyFailedRulesRemovesAddedHandlers(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	o := f.opts(f.a)
	o.extra = true
	if _, err := Build(config(o), ""); err != nil {
		t.Skipf("config with a missing balancer does not build here (%v): rollback not reachable", err)
	}
	if _, err := s.Apply(config(o), ""); err == nil {
		t.Fatal("rules with a missing balancer were accepted")
	}
	if h := s.inst.Outbound.GetHandler("extra"); h != nil {
		t.Fatal("outbound added by the failed Apply is still installed")
	}
	x, err := dialVia(f.in, f.target.port())
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := echoOnce(x, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(config(f.opts(f.b)), ""); err != nil {
		t.Fatalf("next Apply after the failed one: %v", err)
	}
}

// The data path's routing callback never waits for the session lock: Close, Apply and
// Renew hold it while flows close, and closing a UDP flow waits for the TUN's UDP handler,
// which may be routing a new destination right then. Run with -race.
func TestUDPRouteDoesNotWaitForSession(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	src := xnet.UDPDestination(xnet.ParseAddress("172.19.0.1"), 50000)
	s.mu.Lock()
	done := make(chan string, 1)
	go func() { done <- s.udpRoute(src, xnet.UDPDestination(xnet.ParseAddress("203.0.113.1"), 3478)) }()
	select {
	case r := <-done:
		if r != "proxy" {
			t.Errorf("route %q", r)
		}
	case <-time.After(2 * time.Second):
		s.mu.Unlock()
		t.Fatal("udpRoute waits for the session lock")
	}
	s.mu.Unlock()

	// A stream of new destinations while the session applies, renews and closes.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				dst := xnet.UDPDestination(xnet.ParseAddress(fmt.Sprintf("203.0.%d.%d", g, i%250)), xnet.Port(1000+i%9))
				_ = s.udpRoute(src, dst)
			}
		}(g)
	}
	deadline := time.AfterFunc(20*time.Second, func() { panic("session operations hung under a UDP routing stream") })
	defer deadline.Stop()
	for i := 0; i < 10; i++ {
		srv := f.a
		if i%2 == 0 {
			srv = f.b
		}
		o := f.opts(srv)
		o.noDirect = i%3 == 0
		if _, err := s.Apply(config(o), ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Renew(); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
	if r := s.udpRoute(src, src); r != "" {
		t.Fatalf("route after Close: %q", r)
	}
}
