package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/idna"

	"luch/internal/model"
	"luch/internal/store"
)

func puny(s string) string { a, _ := idna.ToASCII(s); return a }

func labRedactor(key string) *Redactor {
	r := NewRedactor([]byte(key))
	r.SetKnown([]model.Server{
		{ID: "a", Address: "nl1.vpn-provider.net", Port: 443, Outbound: json.RawMessage(`{"protocol":"vless","settings":{"vnext":[{"address":"nl1.vpn-provider.net","port":443}]},"streamSettings":{"realitySettings":{"serverName":"cdn.camouflage.org"},"xhttpSettings":{"host":"front.example-cdn.com"}}}`)},
		{ID: "b", Address: "185.12.34.56", Port: 8443},
		{ID: "c", Address: "2a01:4f8:c17:1234::1", Port: 443},
		{ID: "d", Address: "сервер.рф", Port: 443},
		{ID: "lab", Address: "127.0.0.1", Port: 443},
		{ID: "e", Address: "x", FullConfig: json.RawMessage(`{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"de.full-json.io","port":443}]},"streamSettings":{"tlsSettings":{"serverName":"sni.full-json.io"}}}]}`)},
	}, []model.Subscription{{URL: "https://panel.sub-host.com/api/sub/abc"}}, nil)
	return r
}

func TestRedactHidesServerHostsWithStableLabels(t *testing.T) {
	r := labRedactor("k1")
	in := strings.Join([]string{
		"2026/12/24 00:00:01.123 [Warning] proxy/vless/outbound: failed to dial nl1.vpn-provider.net:443 > dial tcp 185.12.34.57:443: i/o timeout",
		"transport/internet/tcp: dialing TCP to tcp:[2a01:4f8:c17:1234::1]:443",
		"reality: SNI cdn.camouflage.org, host front.example-cdn.com",
		"сервер.рф и " + puny("сервер.рф") + ", sni.full-json.io, DE.FULL-JSON.IO.",
		"lookup panel.sub-host.com: no such host",
		"via 185.12.34.56:8443 and 2a01:04f8:0c17:1234:0:0:0:1",
		"v6 public 2a00:1450:4001:82a::200e and mapped ::ffff:93.184.216.34",
	}, "\n")
	out := r.Redact(in)
	for _, bad := range []string{"vpn-provider", "185.12.34", "2a01:4f8", "2a01:04f8", "camouflage", "example-cdn", "сервер.рф", puny("сервер.рф"), "full-json", "FULL-JSON", "sub-host", "2a00:1450", "93.184.216.34"} {
		if strings.Contains(out, bad) {
			t.Fatalf("leaked %q:\n%s", bad, out)
		}
	}
	// One server reads the same everywhere: address in Xray and Go lines, both IPv6 forms,
	// both spellings of an IDN domain, different letter case.
	lab := r.Label("nl1.vpn-provider.net")
	if !regexp.MustCompile(`^srv-[0-9a-f]{6}$`).MatchString(lab) || strings.Count(out, lab) != 1 {
		t.Fatalf("label %q:\n%s", lab, out)
	}
	if v6 := r.Label("2a01:4f8:c17:1234::1"); strings.Count(out, v6) != 2 {
		t.Fatalf("IPv6 label %q should appear twice:\n%s", v6, out)
	}
	if idn := r.Label("сервер.рф"); strings.Count(out, idn) != 2 || idn != r.Label(puny("сервер.рф")) {
		t.Fatalf("IDN label %q:\n%s", idn, out)
	}
	if strings.Count(out, r.Label("de.full-json.io")) != 1 || !strings.Contains(out, r.Label("185.12.34.56")+":8443") {
		t.Fatalf("labels missing:\n%s", out)
	}
	if !strings.HasPrefix(r.Label("panel.sub-host.com"), "sub-") || !strings.HasPrefix(r.Label("185.12.34.57"), "ip-") {
		t.Fatalf("kinds: %q %q", r.Label("panel.sub-host.com"), r.Label("185.12.34.57"))
	}
	// Same key = same label in the next run; another install cannot match them.
	if labRedactor("k1").Label("nl1.vpn-provider.net") != lab || labRedactor("k2").Label("nl1.vpn-provider.net") == lab {
		t.Fatal("labels must depend on the install key only")
	}
}

func TestRedactKeepsLocalTestAndTunAddresses(t *testing.T) {
	r := labRedactor("k")
	in := "listening 127.0.0.1:10808, tun 172.19.0.1 fdfe:dcba:9876::1, fake 198.18.0.5, lab 203.0.113.80 198.51.100.7 192.0.2.1 2001:db8::5, lan 192.168.1.10 fe80::1%eth0, dns 1.1.1.1 8.8.8.8 ::1, " +
		"time 15:04:05, Xray 26.12.22, Windows 10.0.19045.5247, www.google.com:443 geoip.dat"
	if out := r.Redact(in); out != in {
		t.Fatalf("changed:\n%s\n%s", in, out)
	}
}

func TestRedactStillHidesKeys(t *testing.T) {
	out := labRedactor("k").Redact(`vless://22222222-2222-4222-8222-222222222222@nl1.vpn-provider.net:443?pbk=abc#x {"password":"hunter2"}`)
	for _, bad := range []string{"2222-4222", "vpn-provider", "hunter2", "pbk=abc"} {
		if strings.Contains(out, bad) {
			t.Fatalf("leaked %q in %s", bad, out)
		}
	}
}

// The App's log and diagnostics file carry labels, not hosts, and the probe table names
// each server by the same label as the log lines; the key survives a restart.
func TestDiagnosticsHideServerHosts(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.OpenWith(filepath.Join(dir, "data"), store.Plain())
	_ = st.Save(store.State{Servers: []model.Server{{ID: "a", Name: "NL", Address: "nl1.vpn-provider.net", Port: 443, Protocol: "vless"}, {ID: "b", Address: "185.12.34.56", Port: 443, Protocol: "trojan"}}})
	open := func() *App {
		a, err := New(Options{DataDir: filepath.Join(dir, "data"), Store: st, SysProxy: noSys{}, NetworkID: func() string { return "n" }})
		if err != nil {
			t.Fatal(err)
		}
		Startup(a)
		return a
	}
	a := open()
	a.logs.add("xray", "proxy/vless/outbound: failed to dial nl1.vpn-provider.net:443 > dial tcp 185.12.34.56:443: refused, [2a01:4f8::7]:443")
	path, err := a.ExportDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	text := string(b) + strings.Join(a.GetLogs(0), "\n")
	for _, bad := range []string{"vpn-provider", "185.12.34.56", "2a01:4f8"} {
		if strings.Contains(text, bad) {
			t.Fatalf("leaked %q:\n%s", bad, text)
		}
	}
	lab := a.redact.Label("nl1.vpn-provider.net")
	if strings.Count(text, lab) < 2 {
		t.Fatalf("label %s should be in the probe table and the log:\n%s", lab, text)
	}
	Shutdown(a)
	a2 := open()
	defer Shutdown(a2)
	if a2.redact.Label("nl1.vpn-provider.net") != lab {
		t.Fatal("label changed after restart")
	}
}

func TestRetryGeoBacksOffUntilSuccess(t *testing.T) {
	var waits []time.Duration
	tries := 0
	n := retryGeo(context.Background(), []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond}, func() (bool, error) {
		tries++
		return tries == 5, errors.New("503")
	}, func(_ int, w time.Duration, _ error) { waits = append(waits, w) })
	want := []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond, 3 * time.Millisecond}
	if n != 5 || len(waits) != 4 {
		t.Fatalf("tries %d waits %v", n, waits)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits %v, want %v", waits, want)
		}
	}
}

func TestRetryGeoStopsWhenDisconnected(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var tries atomic.Int32
	done := make(chan int)
	go func() {
		done <- retryGeo(ctx, []time.Duration{time.Hour}, func() (bool, error) { tries.Add(1); return false, errors.New("x") }, nil)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case n := <-done:
		if n != 1 || tries.Load() != 1 {
			t.Fatalf("tries %d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not stop on disconnect")
	}
	if defaultGeoRetry[0] > time.Minute || defaultGeoRetry[len(defaultGeoRetry)-1] > 10*time.Minute {
		t.Fatal("default retry schedule out of range")
	}
}

// Saving must not read the probe maps while probes write them (go test -race caught the
// debounced save marshalling a.st outside the lock).
func TestSaveWhileProbesWrite(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.OpenWith(dir, store.Plain())
	a, err := New(Options{DataDir: dir, Store: st, SysProxy: noSys{}, NetworkID: func() string { return "n" }})
	if err != nil {
		t.Fatal(err)
	}
	Startup(a)
	defer Shutdown(a)
	deadline := time.Now().Add(1600 * time.Millisecond)
	for i := 0; time.Now().Before(deadline); i++ {
		a.mu.Lock()
		if a.st.Probes["n"] == nil {
			a.st.Probes["n"] = map[string]model.Probe{}
		}
		a.st.Probes["n"][string(rune('a'+i%26))] = model.Probe{State: model.ProbeOK, At: int64(i)}
		a.saveLocked()
		a.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
}
