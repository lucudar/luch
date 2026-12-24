package app

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func zzApp(t *testing.T, netFn func() string) *App {
	a, err := New(Options{DataDir: t.TempDir(), Deps: RealDeps(), SysProxy: &fakeSys{}, NetworkID: netFn})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	return a
}

// a queued background search that started on the old network must not wipe the new one's addresses
func TestLateWarmAllKeepsNewNetwork(t *testing.T) {
	var id atomic.Value
	id.Store("n1")
	a := zzApp(t, func() string { return id.Load().(string) })
	defer Shutdown(a)
	var slow atomic.Bool
	slow.Store(true)
	gate := make(chan struct{})
	a.resolve.setLookup(func(ctx context.Context, h string) ([]netip.Addr, error) {
		if slow.Load() {
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	})
	ss, err := a.ImportText("vless://" + testUUID + "@chosen.luch-lab.example:443?type=tcp&security=none&encryption=none#C") // search 1 on n1, waits
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	a.warmAll("после обновления подписки") // search 2 on n1, queued
	id.Store("n2")
	slow.Store(false)
	a.warmServers(context.Background(), ss[0].ID)
	_, fresh, _ := a.resolve.get("chosen.luch-lab.example")
	a.resolve.mu.Lock()
	t.Logf("after Connect's search: fresh=%v net=%s", fresh, a.resolve.netID)
	a.resolve.mu.Unlock()
	// from now on no DNS (kill switch / frozen tunnel)
	a.resolve.setLookup(func(ctx context.Context, h string) ([]netip.Addr, error) { return deadDNS(ctx, h) })
	close(gate)
	time.Sleep(700 * time.Millisecond)
	_, _, have := a.resolve.get("chosen.luch-lab.example")
	a.resolve.mu.Lock()
	n := a.resolve.netID
	a.resolve.mu.Unlock()
	t.Logf("after the queued old search: have=%v net=%s", have, n)
	if !have || n != "n2" {
		t.Fatal("address of the current network lost")
	}
}

func zzShutdownOnce(t *testing.T) (left bool) {
	a := zzApp(t, func() string { return "lab" })
	ctx, cancel := context.WithCancel(a.ctx())
	c := &connection{ctx: ctx, cancel: cancel, mode: "proxy"}
	a.mu.Lock()
	a.conn = c
	a.status.State = "on"
	a.mu.Unlock()
	a.connectMu.Lock() // a switch is running
	var wg sync.WaitGroup
	wg.Add(1)
	sd := make(chan struct{})
	go func() { Shutdown(a); close(sd) }()
	for {
		a.pendMu.Lock()
		n := a.clicks
		a.pendMu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	go func() { defer wg.Done(); _ = a.connect("nope", true) }() // settings goroutine / click
	time.Sleep(20 * time.Millisecond)
	a.connectMu.Unlock()
	<-sd
	a.mu.Lock()
	left = a.conn == c
	a.mu.Unlock()
	wg.Wait()
	a.mu.Lock()
	if a.conn == c {
		t.Log("old connection never torn down")
	}
	a.mu.Unlock()
	return left
}

func TestShutdownTearsDownDespiteQueuedConnect(t *testing.T) {
	n := 0
	for i := 0; i < 60; i++ {
		if zzShutdownOnce(t) {
			n++
		}
	}
	t.Logf("Shutdown returned with the old connection still up: %d of 60", n)
	if n > 0 {
		t.Fail()
	}
}

// settings saved right after «Отключить» while a switch holds connectMu
func TestSettingsRestartDoesNotUndoDisconnect(t *testing.T) {
	a := zzApp(t, func() string { return "lab" })
	defer Shutdown(a)
	ctx, cancel := context.WithCancel(a.ctx())
	a.mu.Lock()
	a.conn = &connection{ctx: ctx, cancel: cancel, mode: "proxy"}
	a.mu.Unlock()
	a.connectMu.Lock()
	off := make(chan struct{})
	go func() { _ = a.Disconnect(); close(off) }()
	time.Sleep(50 * time.Millisecond)
	s := a.GetSettings()
	s.Fragment = "on"
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	a.connectMu.Unlock()
	<-off
	time.Sleep(300 * time.Millisecond)
	st := a.GetStatus()
	t.Logf("after Отключить + settings: state=%s err=%q", st.State, st.Error)
	if st.State != "off" {
		t.Fail()
	}
}

// No adapter for a moment (NetworkID "unknown"): the cache stays, a lookup then writes nothing.
func TestUnknownNetworkKeepsAddresses(t *testing.T) {
	var r resolver
	r.network("n1")
	r.setLookup(func(ctx context.Context, h string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.4")}, nil
	})
	if _, err := r.lookup(context.Background(), "a.luch-lab.example"); err != nil {
		t.Fatal(err)
	}
	if r.network("unknown") || r.network("") {
		t.Fatal("unknown network counted as a change")
	}
	if _, fresh, _ := r.get("a.luch-lab.example"); !fresh || r.current() != "n1" {
		t.Fatal("unknown network dropped the cache")
	}
	if _, _, err := r.lookupOn(context.Background(), "b.luch-lab.example", "unknown"); err != nil {
		t.Fatal(err)
	}
	if _, _, have := r.get("b.luch-lab.example"); have {
		t.Fatal("a lookup on an unknown network wrote to the cache")
	}
}
