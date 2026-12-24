package app

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/store"
)

func poll(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func legacyState() store.State {
	return store.State{
		Subscriptions: []model.Subscription{{ID: "s1", Name: "Sub", URL: "https://sub.example/x", UpdateHours: 12, UpdatedAt: time.Now().Unix()}, {ID: ManualSubID, Name: "Вручную"}},
		Servers: []model.Server{
			{ID: "old-hy2", SubID: "s1", Name: "Germany HY2", Protocol: "hysteria2", Core: model.CoreSingbox, Unsupported: legacyHyGeneric},
			{ID: "old-pin", SubID: "s1", Name: "NL HY2", Protocol: "hysteria2", Unsupported: legacyHy2Pin},
			{ID: "vless-1", SubID: "s1", Name: "VLESS", Protocol: "vless", Address: "a.example", Port: 443},
			{ID: "m-hy2", SubID: ManualSubID, Name: "Manual HY2", Protocol: "hy2", Unsupported: legacyHyGeneric},
			// A real error of another protocol stays as it is.
			{ID: "tuic-bad", SubID: "s1", Name: "TUIC", Protocol: "tuic", Unsupported: legacyHyGeneric},
		},
		Settings:     model.Settings{Mode: "proxy", Fragment: "off", ServerID: "old-hy2", Favorites: []string{"old-hy2", "vless-1"}},
		LastServerID: "old-pin",
	}
}

// Servers 0.3.1 could not parse come back after the upgrade by downloading their
// subscription again; the chosen server and favorites follow them to their new IDs.
func TestLegacyHysteriaRevivedByRefresh(t *testing.T) {
	a := newTestApp(t, nil)
	if err := a.store.Save(legacyState()); err != nil {
		t.Fatal(err)
	}
	var fetches atomic.Int32
	a.opt.Deps.Fetch = func(ctx context.Context, sub model.Subscription, hwid string) (model.Subscription, []model.Server, []model.RoutingProfile, error) {
		fetches.Add(1)
		return sub, []model.Server{
			{ID: "new-hy2", Name: "Germany HY2", Protocol: "hysteria2", Core: model.CoreXray, Address: "h.example", Port: 443},
			{ID: "new-pin", Name: "NL HY2", Protocol: "hysteria2", Core: model.CoreXray, Address: "n.example", Port: 443},
			{ID: "vless-1", Name: "VLESS", Protocol: "vless", Address: "a.example", Port: 443},
		}, nil, nil
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)
	poll(t, "subscription downloaded again", 5*time.Second, func() bool {
		for _, s := range a.ListServers("s1") {
			if s.ID == "new-hy2" && s.Unsupported == "" {
				return true
			}
		}
		return false
	})
	if fetches.Load() != 1 {
		t.Fatalf("fetches %d, want exactly one", fetches.Load())
	}
	st := a.GetSettings()
	if st.ServerID != "new-hy2" || len(st.Favorites) != 2 || st.Favorites[0] != "new-hy2" || st.Favorites[1] != "vless-1" {
		t.Fatalf("references not moved: server %q favorites %v", st.ServerID, st.Favorites)
	}
	a.mu.Lock()
	last := a.st.LastServerID
	pending := len(a.hyPending)
	a.mu.Unlock()
	if last != "new-pin" || pending != 0 {
		t.Fatalf("last %q pending %d", last, pending)
	}
	for _, s := range a.ListServers(ManualSubID) {
		if s.ID == "m-hy2" && s.Unsupported != HyRepasteReason {
			t.Fatalf("pasted link: %q", s.Unsupported)
		}
	}
	logs := strings.Join(a.GetLogs(0), "\n")
	if !strings.Contains(logs, "добавьте ссылки заново") || !strings.Contains(logs, "подписка обновлена (при запуске)") {
		t.Fatalf("log:\n%s", logs)
	}
}

// A failed download keeps the old list with a clear reason and leaves one retry for after
// the first connection; nothing is switched on from the saved record.
func TestLegacyHysteriaRefreshFails(t *testing.T) {
	a := newTestApp(t, nil)
	if err := a.store.Save(legacyState()); err != nil {
		t.Fatal(err)
	}
	a.opt.Deps.Fetch = func(ctx context.Context, sub model.Subscription, hwid string) (model.Subscription, []model.Server, []model.RoutingProfile, error) {
		return sub, nil, nil, errors.New("Подписка не загрузилась: нет связи")
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)
	poll(t, "refresh tried", 5*time.Second, func() bool {
		return strings.Contains(strings.Join(a.GetLogs(0), "\n"), "подписка не обновилась (при запуске)")
	})
	for _, s := range a.ListServers("s1") {
		switch s.ID {
		case "old-hy2", "old-pin":
			if s.Unsupported != HyRefreshReason {
				t.Fatalf("%s: %q", s.ID, s.Unsupported)
			}
		case "tuic-bad":
			if s.Unsupported != legacyHyGeneric {
				t.Fatalf("other protocol touched: %q", s.Unsupported)
			}
		}
	}
	if ids := a.hyRetryAfterConnect(); len(ids) != 1 || ids[0] != "s1" {
		t.Fatalf("retry after connect: %v", ids)
	}
	if ids := a.hyRetryAfterConnect(); ids != nil {
		t.Fatalf("second retry handed out: %v", ids)
	}
	// Next launch: the marked servers are still recognised.
	if subs, _ := markLegacyHy(a.servers("s1")); len(subs) != 1 {
		t.Fatalf("marked servers not recognised again: %v", subs)
	}
}

func TestRemapIDs(t *testing.T) {
	old := []model.Server{
		{ID: "a", Name: "A", Protocol: "hy2", Address: "x", Port: 1},
		{ID: "b", Name: "B"},
		{ID: "c", Name: "Same"}, {ID: "d", Name: "Same"}, // ambiguous: left alone
		{ID: "keep", Name: "K"},
	}
	cur := []model.Server{
		{ID: "a2", Name: "A", Protocol: "hysteria2", Address: "x", Port: 1},
		{ID: "b2", Name: "B", Address: "y", Port: 2},
		{ID: "e", Name: "Same"}, {ID: "f", Name: "Same"},
		{ID: "keep", Name: "K"},
	}
	m := remapIDs(old, cur)
	if len(m) != 2 || m["a"] != "a2" || m["b"] != "b2" {
		t.Fatalf("%v", m)
	}
}

// A pasted link again replaces what the previous version saved as unsupported.
func TestRepasteReplacesUnsupported(t *testing.T) {
	a := newTestApp(t, nil)
	st := legacyState()
	if err := a.store.Save(st); err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)
	a.opt.Deps.Parse = func(string) ([]model.Server, error) {
		return []model.Server{{ID: "m-hy2", Name: "Manual HY2", Protocol: "hysteria2", Core: model.CoreXray, Address: "m.example", Port: 443}}, nil
	}
	if _, err := a.ImportText("hy2://pass@m.example:443?security=tls#Manual%20HY2"); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range a.ListServers(ManualSubID) {
		if s.ID == "m-hy2" {
			n++
			if s.Unsupported != "" || s.Address != "m.example" {
				t.Fatalf("not replaced: %+v", s)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d copies", n)
	}
}

// The databases are applied only after traffic pauses.
func TestWaitQuiet(t *testing.T) {
	a := newTestApp(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &connection{ctx: ctx, cancel: cancel}
	a.mu.Lock()
	a.conn = c
	a.mu.Unlock()
	a.setStatus(func(s *model.Status) { s.State = model.StateOn; s.Down = 1 << 20 })
	done := make(chan time.Time, 1)
	t0 := time.Now()
	go func() {
		if a.waitQuiet(c, 300*time.Millisecond) {
			done <- time.Now()
		}
		close(done)
	}()
	time.Sleep(600 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("applied during traffic")
	default:
	}
	a.setStatus(func(s *model.Status) { s.Down = 100 })
	at, ok := <-done
	if !ok || at.Sub(t0) < 900*time.Millisecond {
		t.Fatalf("quiet wait: ok=%v after %v", ok, at.Sub(t0))
	}
	// The connection ending stops the wait.
	a.setStatus(func(s *model.Status) { s.Down = 1 << 20 })
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	if a.waitQuiet(c, time.Hour) {
		t.Fatal("wait must end with the connection")
	}
}

// A TUN DNS that loses the first answers: the query is sent again within the attempt, so
// the check passes in well under a second instead of losing a whole 3 s attempt per answer
// (7-9 s to "connected" on a real PC).
func TestTunProbeResendsLostDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var got atomic.Int32
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if got.Add(1) <= 2 || n < 12 {
				continue // the first two are lost
			}
			b[2] |= 0x80
			_, _ = pc.WriteTo(b[:n], from)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	t0 := time.Now()
	sends, err := dnsAsk(ctx, pc.LocalAddr().String(), "example.test", dnsResend)
	if err != nil || sends != 3 {
		t.Fatalf("sends %d err %v", sends, err)
	}
	if d := time.Since(t0); d > 1500*time.Millisecond {
		t.Fatalf("took %v", d)
	}
	var lines []string
	p := tunProbe{adapterUp: func() bool { return true }, dns: pc.LocalAddr().String(), targets: []tunTarget{{"example.test", "http://127.0.0.1:1/"}}, report: func(l string) { lines = append(lines, l) }}
	_ = p.run(context.Background(), 800*time.Millisecond)
	if len(lines) != 1 || !strings.Contains(lines[0], "отправок запроса") || !strings.Contains(lines[0], "не прошла") {
		t.Fatalf("report: %v", lines)
	}
}
