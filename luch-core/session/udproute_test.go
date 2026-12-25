package session

import (
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

// The route names the UDP full-cone grouping uses (tun.SetUDPRoute) follow the live rules,
// including after a change in place.
func TestUDPRouteFollowsRules(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	src := xnet.UDPDestination(xnet.ParseAddress("172.19.0.1"), 50000)
	direct := xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), xnet.Port(f.direct.port()))
	other := xnet.UDPDestination(xnet.ParseAddress("203.0.113.10"), 3478)
	if got := s.udpRoute(src, direct); got != "direct" {
		t.Fatalf("direct destination: %q", got)
	}
	if got := s.udpRoute(src, other); got != "proxy" {
		t.Fatalf("other destination: %q", got)
	}
	o := f.opts(f.a)
	o.blockPort = 3478
	if _, err := s.Apply(config(o), ""); err != nil {
		t.Fatal(err)
	}
	if got := s.udpRoute(src, other); got != "block" {
		t.Fatalf("after the change: %q", got)
	}
}
