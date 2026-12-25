package app

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"luch/internal/model"
)

func TestReportDiversityNumbersOnly(t *testing.T) {
	now := time.Now()
	servers := []model.Server{
		{ID: "a", SubID: "subscription-fixture", Name: "Private Fixture Service Name", Address: "203.0.113.1", Protocol: "vless", Transport: "tcp"},
		{ID: "b", SubID: "subscription-fixture", Address: "203.0.113.1", Protocol: "trojan"},
		{ID: "c", SubID: "subscription-fixture", Address: "203.0.114.2", Protocol: "hysteria2"},
		{ID: "d", SubID: "subscription-fixture", Address: "198.51.100.3", Protocol: "tuic"},
		{ID: "e", SubID: "subscription-fixture", Address: "already-resolved.report.example", Protocol: "vless", Transport: "QUIC"},
		{ID: "f", SubID: "subscription-fixture", Address: "unresolved.report.example", Protocol: "wireguard"},
		{ID: "g", SubID: "subscription-fixture", Address: "2001:db8:1::1", Protocol: "hysteria"},
		{ID: "h", SubID: "subscription-fixture", Address: "[2001:db8:2::1]", Protocol: "HY2"},
		{ID: "i", SubID: "subscription-fixture", Address: "::ffff:203.0.113.1", Protocol: "vmess"},
		{ID: "j", SubID: "subscription-fixture", Address: "unresolved-second.report.example", Protocol: "trojan"},
		{ID: "manual", SubID: ManualSubID, Address: "192.0.2.1", Protocol: "vless"},
		{ID: "unowned", Address: "192.0.2.2", Protocol: "vless"},
	}
	probes := map[string]model.Probe{
		"a": {State: model.ProbeOK}, "b": {State: model.ProbeDown}, "c": {State: model.ProbeSlow},
		"d": {State: model.ProbeFrozen}, "e": {State: model.ProbeOK}, "f": {State: model.ProbeOK},
		"g": {State: model.ProbeSlow}, "h": {State: model.ProbeBlocked}, "i": {State: model.ProbeOK},
	}
	cached := map[string]resolved{
		"already-resolved.report.example": {ip: "192.0.2.55", at: now.Add(-time.Hour)},
	}
	d := countReportDiversity(servers, probes, cached, now)
	if d.servers != 10 || d.tcp != 4 || d.udp != 6 || d.passing != 6 || d.unresolved != 2 || d.unresolvedPassing != 1 || d.cached != 1 || d.stale != 1 {
		t.Fatalf("counts servers=%d tcp=%d udp=%d passing=%d missing=%d missingPassing=%d cached=%d stale=%d",
			d.servers, d.tcp, d.udp, d.passing, d.unresolved, d.unresolvedPassing, d.cached, d.stale)
	}
	if len(d.ips) != 6 || len(d.v4) != 4 || len(d.v6) != 2 || len(d.v4p24) != 4 || len(d.v4p16) != 3 || len(d.v6p48) != 2 || len(d.v6p32) != 1 || len(d.passing16) != 2 {
		t.Fatalf("distinct counts: IP=%d v4=%d v6=%d /24=%d /16=%d /48=%d /32=%d passing16=%d",
			len(d.ips), len(d.v4), len(d.v6), len(d.v4p24), len(d.v4p16), len(d.v6p48), len(d.v6p32), len(d.passing16))
	}
	text := d.text()
	for _, s := range servers {
		for _, secret := range []string{s.ID, s.SubID, s.Name, s.Address} {
			// Single-character fixture IDs are not identifying output; names/addresses are.
			if len(secret) > 3 && strings.Contains(text, secret) {
				t.Fatalf("diversity section leaks fixture identifier %q", secret)
			}
		}
	}
	if strings.Contains(text, "192.0.2.55") {
		t.Fatal("cached address leaked")
	}
	note := "/16 — приближение: разные /16 могут принадлежать одному хостеру, одинаковые — разным"
	if !strings.Contains(text, note) {
		t.Fatal("missing honest prefix disclaimer")
	}
}

func TestReportDiversityCacheEpochAndNoLookup(t *testing.T) {
	a := newReportFixture(t)
	a.st.Servers = []model.Server{{ID: "fixture", SubID: "subscription-fixture", Address: "CACHED.REPORT.EXAMPLE.", Protocol: "vless"}}
	a.st.Probes = map[string]map[string]model.Probe{
		"fixture": {"fixture": {State: model.ProbeSlow}},
		"old":     {"fixture": {State: model.ProbeDown}},
	}
	a.resolve.cache = map[string]resolved{"cached.report.example": {ip: "203.0.113.4", at: time.Now()}}
	a.resolve.netID = "fixture"
	a.resolve.setLookup(func(context.Context, string) ([]netip.Addr, error) {
		t.Error("diversity must not resolve addresses")
		return nil, nil
	})
	s := a.reportDiversity("fixture")
	if !strings.Contains(s, "Различных известных IP: 1") || !strings.Contains(s, "ok/slow): 1") || !strings.Contains(s, "Не удалось учесть IP серверов: 0") {
		t.Fatal(s)
	}
	for _, netID := range []string{"other", "unknown", ""} {
		s := a.reportDiversity(netID)
		if !strings.Contains(s, "Различных известных IP: 0") || !strings.Contains(s, "Не удалось учесть IP серверов: 1") {
			t.Fatal(s)
		}
	}
	if strings.Contains(a.reportDiversity("fixture"), "IPv6 /48:") {
		t.Fatal("unexpected IPv6 prefixes without an IPv6 address")
	}
}

func TestReportDiversityConcurrentSnapshots(t *testing.T) {
	a := newReportFixture(t)
	a.resolve.network("fixture")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			a.mu.Lock()
			a.st.Servers = []model.Server{{SubID: "subscription-fixture", Address: "cached.report.example"}}
			a.mu.Unlock()
			a.resolve.mu.Lock()
			a.resolve.cache = map[string]resolved{"cached.report.example": {ip: "203.0.113.4", at: time.Now()}}
			a.resolve.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = a.reportDiversity("fixture")
		}
	}()
	wg.Wait()
}
