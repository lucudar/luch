package session

import (
	"net"
	"testing"
	"time"
)

// Renew (network changed, woke up): every outbound is fresh, old flows end, new ones work,
// and the counter says so.
func TestRenewReplacesAllOutbounds(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	x, err := dialVia(f.in, f.target.port())
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := echoOnce(x, "before"); err != nil {
		t.Fatal(err)
	}
	before := Stats().Renews
	res, err := s.Renew()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Replaced) != 3 {
		t.Fatalf("renewed %v", res.Replaced)
	}
	x.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := x.Read(make([]byte, 1)); err == nil {
		t.Fatal("a flow of the old generation still runs")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("a flow of the old generation not ended within 3 s")
	}
	y, err := dialVia(f.in, f.target.port())
	if err != nil {
		t.Fatal(err)
	}
	defer y.Close()
	if err := echoOnce(y, "after"); err != nil || f.a.count.Load() != 2 {
		t.Fatalf("after renew: %v, server A carried %d", err, f.a.count.Load())
	}
	if Stats().Renews != before+1 {
		t.Fatal("renew not counted")
	}
}
