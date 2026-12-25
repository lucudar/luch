// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Luch tests for the change in udp_fullcone.go (route-aware full-cone UDP flows).

package tun

import (
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type flowRecorder struct {
	mu         sync.Mutex
	dispatched map[net.Destination]int      // first destination of each flow -> flows opened
	got        map[net.Destination][]string // first destination of the flow -> packets it carried
	conns      []net.Conn
}

func newRecorder() (*flowRecorder, *udpConnectionHandler) {
	r := &flowRecorder{dispatched: map[net.Destination]int{}, got: map[net.Destination][]string{}}
	h := newUdpConnectionHandler(func(conn net.Conn, dest net.Destination) {
		r.mu.Lock()
		r.dispatched[dest]++
		r.conns = append(r.conns, conn)
		r.mu.Unlock()
		b := make([]byte, 2048)
		for {
			n, err := conn.Read(b)
			if err != nil {
				return
			}
			r.mu.Lock()
			r.got[dest] = append(r.got[dest], string(b[:n]))
			r.mu.Unlock()
		}
	}, func(data []byte, src net.Destination, dst net.Destination) error { return nil })
	return r, h
}

func (r *flowRecorder) wait(t *testing.T, packets int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		n := 0
		for _, v := range r.got {
			n += len(v)
		}
		r.mu.Unlock()
		if n >= packets {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("not all %d packets arrived: %v", packets, r.got)
}

func udp(a, b, c, d byte, port net.Port) net.Destination {
	return net.UDPDestination(net.IPAddress([]byte{a, b, c, d}), port)
}

var (
	tunSrc  = udp(172, 19, 0, 1, 50000)
	stun1   = udp(203, 0, 113, 10, 3478) // through the VPN
	stun2   = udp(203, 0, 113, 11, 3478) // through the VPN
	ruSite  = udp(77, 88, 8, 8, 443)     // direct
	tunDNS  = udp(172, 19, 0, 2, 53)     // to the DNS outbound
	routeOf = func(src, dst net.Destination) string {
		switch dst {
		case ruSite:
			return "direct"
		case tunDNS:
			return "luch-dns-out"
		}
		return "proxy"
	}
)

// Same route: one flow (one outbound session, one external port) for every destination of
// the local port; full-cone NAT for games, voice, STUN.
func TestLuchUDPSameRouteSharesOneFlow(t *testing.T) {
	SetUDPRoute(routeOf)
	defer SetUDPRoute(nil)
	r, h := newRecorder()
	defer h.closeAll()
	h.HandlePacket(tunSrc, stun1, buf.FromBytes([]byte("s1")))
	h.HandlePacket(tunSrc, stun2, buf.FromBytes([]byte("s2")))
	r.wait(t, 2)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.conns) != 1 || r.dispatched[stun1] != 1 || len(r.got[stun1]) != 2 {
		t.Fatalf("want one shared flow, got dispatches %v packets %v", r.dispatched, r.got)
	}
}

// Different routes from one local port: direct -> proxy and proxy -> DNS each get a flow
// of their own (upstream sent them along the first flow's route: a leak past the VPN, or
// DNS sent to the server).
func TestLuchUDPDifferentRouteGetsOwnFlow(t *testing.T) {
	SetUDPRoute(routeOf)
	defer SetUDPRoute(nil)
	r, h := newRecorder()
	defer h.closeAll()
	h.HandlePacket(tunSrc, ruSite, buf.FromBytes([]byte("ru")))
	h.HandlePacket(tunSrc, stun1, buf.FromBytes([]byte("vpn")))
	h.HandlePacket(tunSrc, tunDNS, buf.FromBytes([]byte("dns")))
	h.HandlePacket(tunSrc, ruSite, buf.FromBytes([]byte("ru2")))
	r.wait(t, 4)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dispatched[ruSite] != 1 || r.dispatched[stun1] != 1 || r.dispatched[tunDNS] != 1 || len(r.conns) != 3 {
		t.Fatalf("want one flow per route, got %v", r.dispatched)
	}
	if len(r.got[ruSite]) != 2 || len(r.got[stun1]) != 1 || len(r.got[tunDNS]) != 1 {
		t.Fatalf("packets per flow: %v", r.got)
	}
}

// Upstream behaviour without a route function (the leak this fixes): everything from the
// port joins the first flow.
func TestLuchUDPWithoutRouteIsUpstream(t *testing.T) {
	SetUDPRoute(nil)
	r, h := newRecorder()
	defer h.closeAll()
	h.HandlePacket(tunSrc, ruSite, buf.FromBytes([]byte("ru")))
	h.HandlePacket(tunSrc, stun1, buf.FromBytes([]byte("vpn")))
	r.wait(t, 2)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.conns) != 1 || len(r.got[ruSite]) != 2 {
		t.Fatalf("upstream behaviour changed: %v", r.got)
	}
}

// After a routing change (new generation) a new destination does not join a flow opened
// under the old rules, even with the same route name.
func TestLuchUDPNewGenerationNewFlow(t *testing.T) {
	SetUDPRoute(routeOf)
	defer SetUDPRoute(nil)
	r, h := newRecorder()
	defer h.closeAll()
	h.HandlePacket(tunSrc, stun1, buf.FromBytes([]byte("a")))
	NextUDPGeneration()
	h.HandlePacket(tunSrc, stun2, buf.FromBytes([]byte("b")))
	h.HandlePacket(tunSrc, stun1, buf.FromBytes([]byte("a2"))) // the open flow keeps its destination
	r.wait(t, 3)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.conns) != 2 || len(r.got[stun1]) != 2 || len(r.got[stun2]) != 1 {
		t.Fatalf("got %v", r.got)
	}
}

// Replies from an address the program has not written to come back to the local socket
// (reply source taken from the packet): the second half of full-cone NAT.
func TestLuchUDPReplyFromOtherAddress(t *testing.T) {
	SetUDPRoute(routeOf)
	defer SetUDPRoute(nil)
	type sent struct{ src, dst net.Destination }
	var mu sync.Mutex
	var out []sent
	ready := make(chan net.Conn, 1)
	h := newUdpConnectionHandler(func(conn net.Conn, dest net.Destination) {
		ready <- conn
		b := make([]byte, 2048)
		for {
			if _, err := conn.Read(b); err != nil {
				return
			}
		}
	}, func(data []byte, src net.Destination, dst net.Destination) error {
		mu.Lock()
		out = append(out, sent{src, dst})
		mu.Unlock()
		return nil
	})
	defer h.closeAll()
	third := udp(203, 0, 113, 12, 3479)
	h.HandlePacket(tunSrc, stun1, buf.FromBytes([]byte("stun")))
	var conn net.Conn
	select {
	case conn = <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("no flow")
	}
	b := buf.FromBytes([]byte("reply"))
	b.UDP = &third
	if err := conn.(buf.Writer).WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(out) != 1 || out[0].src != third || out[0].dst != tunSrc {
		t.Fatalf("reply written as %+v", out)
	}
}

// A finished flow frees every destination it carried; the next packet opens a new one.
func TestLuchUDPFinishedFlowFreesKeys(t *testing.T) {
	SetUDPRoute(routeOf)
	defer SetUDPRoute(nil)
	r, h := newRecorder()
	defer h.closeAll()
	h.HandlePacket(tunSrc, stun1, buf.FromBytes([]byte("a")))
	h.HandlePacket(tunSrc, stun2, buf.FromBytes([]byte("b")))
	r.wait(t, 2)
	r.mu.Lock()
	c := r.conns[0]
	r.mu.Unlock()
	c.Close()
	h.RLock()
	n, m := len(h.udpConns), len(h.bySrc)
	h.RUnlock()
	if n != 0 || m != 0 {
		t.Fatalf("keys left after the flow finished: %d, sources %d", n, m)
	}
	h.HandlePacket(tunSrc, stun2, buf.FromBytes([]byte("c")))
	r.wait(t, 3)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.conns) != 2 {
		t.Fatalf("no new flow after the old one finished: %d", len(r.conns))
	}
}

// After the rules change a destination already carried by a flow is routed again: one that
// became "through the VPN" leaves its direct flow for a flow of the new route (it must not
// keep going out directly), the flow keeps its other destinations, and a destination whose
// route did not change stays on its flow.
func TestLuchUDPRouteChangeMovesDestination(t *testing.T) {
	var mu sync.Mutex
	viaVPN := false
	SetUDPRoute(func(src, dst net.Destination) string {
		mu.Lock()
		defer mu.Unlock()
		if dst == ruSite && !viaVPN {
			return "direct"
		}
		if dst == stun2 {
			return "direct"
		}
		return "proxy"
	})
	defer SetUDPRoute(nil)
	r, h := newRecorder()
	defer h.closeAll()
	h.HandlePacket(tunSrc, ruSite, buf.FromBytes([]byte("d1")))
	h.HandlePacket(tunSrc, stun2, buf.FromBytes([]byte("d2"))) // joins the direct flow
	r.wait(t, 2)
	mu.Lock()
	viaVPN = true
	mu.Unlock()
	NextUDPGeneration()
	h.HandlePacket(tunSrc, ruSite, buf.FromBytes([]byte("v1")))
	h.HandlePacket(tunSrc, stun2, buf.FromBytes([]byte("d3")))
	r.wait(t, 4)
	r.mu.Lock()
	defer r.mu.Unlock()
	// flows are recorded by their first destination: the direct flow (ruSite) and the new
	// proxy flow, also opened for ruSite
	if len(r.conns) != 2 || r.dispatched[ruSite] != 2 {
		t.Fatalf("want a new flow for the moved destination, got dispatches %v", r.dispatched)
	}
	direct, vpn := 0, 0
	for _, p := range r.got[ruSite] {
		switch p {
		case "d1", "d2", "d3":
			direct++
		case "v1":
			vpn++
		}
	}
	if direct != 3 || vpn != 1 {
		t.Fatalf("packets: %v", r.got)
	}
	h.RLock()
	defer h.RUnlock()
	if e := h.udpConns[flowKey{tunSrc, ruSite}]; e == nil || e.conn.route != "proxy" {
		t.Fatalf("moved destination not on the proxy flow: %+v", e)
	}
	if e := h.udpConns[flowKey{tunSrc, stun2}]; e == nil || e.conn.route != "direct" {
		t.Fatalf("unchanged destination left its flow: %+v", e)
	}
}

// The route function runs with no lock of the handler held. luch-core's route function
// reads the session, whose Close holds the session lock while the instance closes the UDP
// flows (closeAll takes the handler lock): routing under the handler lock deadlocked
// disconnect against a new UDP destination.
func TestLuchUDPRouteNotUnderHandlerLock(t *testing.T) {
	var session sync.Mutex // stands for the session lock
	entered := make(chan struct{})
	SetUDPRoute(func(src, dst net.Destination) string {
		close(entered)
		session.Lock() // like Session.udpRoute before the fix
		defer session.Unlock()
		return "proxy"
	})
	defer SetUDPRoute(nil)
	_, h := newRecorder()
	session.Lock() // Session.Close: holds the session lock ...
	done := make(chan struct{})
	go func() {
		h.HandlePacket(tunSrc, stun1, buf.FromBytes([]byte("x")))
		close(done)
	}()
	<-entered
	closed := make(chan struct{})
	go func() { h.closeAll(); close(closed) }() // ... while the instance closes the flows
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("closeAll blocked by a packet being routed: deadlock")
	}
	session.Unlock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("packet never finished")
	}
	h.RLock()
	defer h.RUnlock()
	if len(h.udpConns) != 0 || len(h.bySrc) != 0 {
		t.Fatalf("a flow opened after closeAll: %d", len(h.udpConns))
	}
}

// Many new destinations from many ports while the rules change and the flows close: no
// race, no deadlock (go test -race).
func TestLuchUDPConcurrentRoutingAndClose(t *testing.T) {
	SetUDPRoute(routeOf)
	defer SetUDPRoute(nil)
	_, h := newRecorder()
	var wg sync.WaitGroup
	stop := make(chan struct{})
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
				src := udp(172, 19, 0, 1, net.Port(40000+g))
				dst := udp(203, 0, byte(g), byte(i%250), net.Port(1000+i%7))
				h.HandlePacket(src, dst, buf.FromBytes([]byte("p")))
				if i%50 == 0 {
					NextUDPGeneration()
				}
			}
		}(g)
	}
	time.Sleep(300 * time.Millisecond)
	done := make(chan struct{})
	go func() { h.closeAll(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("closeAll hung under load")
	}
	close(stop)
	wg.Wait()
}
