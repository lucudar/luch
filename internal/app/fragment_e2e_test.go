package app

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/tun"
)

// Fragment "auto": a server behind DPI that freezes any connection whose TLS ClientHello
// arrives in one segment. Plain probing finds it frozen, the retry with ClientHello
// fragmentation works, the result is remembered for this network and server, and the
// connection is built with fragmentation, carrying real traffic. With "off" the same
// server is unusable.
func TestFragmentAutoAgainstHelloDPI(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	bin, _ = filepath.Abs(bin)
	dir := t.TempDir()
	payload := make([]byte, 131072)
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			// The test host itself breaks: 8 KB, then silence.
			w.Header().Set("Content-Length", "131072")
			w.Write(payload[:8192])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		w.Write(payload)
	}))
	defer blob.Close()
	_, _, cert := selfSigned(t, dir)
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	hs.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	hs.StartTLS()
	defer hs.Close()
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	port := freePortT(t)
	startServerCore(t, bin, map[string]any{
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID, "flow": "xtls-rprx-vision"}}},
			"streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
				"target": hs.Listener.Addr().String(), "serverNames": []string{"localhost"},
				"privateKey": base64.RawURLEncoding.EncodeToString(priv.Bytes()), "shortIds": []string{"abcd"}}}}},
		"outbounds": []any{freedomTo(blob.Listener.Addr().String())}}, "server")
	waitPort(t, port)
	dpi := newFreezer(t, "127.0.0.1:"+strconv.Itoa(port))
	dpi.dpiHello.Store(true)

	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, fmt.Errorf("test: geo off") }
	const testURL = "http://203.0.113.80/blob"
	a, err := New(Options{DataDir: filepath.Join(dir, "data"), CoreDir: filepath.Dir(bin), Deps: deps, SysProxy: &fakeSys{},
		Probe:        prober.Options{URL: testURL, StallTimeout: 1500 * time.Millisecond, Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000},
		Monitor:      time.Hour,
		NetworkID:    func() string { return "dpi-net" },
		OpenElevated: func(context.Context, tun.Options) (tun.Elevated, error) { return nil, tun.ErrNeedSetup },
	})
	if err != nil {
		t.Fatal(err)
	}
	Startup(a)
	defer Shutdown(a)
	link := "vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(dpi.port()) + "?security=reality&type=tcp&sni=localhost&fp=chrome&pbk=" + pbk + "&sid=abcd&flow=xtls-rprx-vision#DPI-Reality"
	srvs, err := a.ImportText(link)
	if err != nil || len(srvs) != 1 {
		t.Fatal(err)
	}
	id := srvs[0].ID

	// "off": the DPI freezes it.
	setFragment(a, "off")
	if err := a.Connect(""); err == nil {
		t.Fatalf("with fragmentation off the server should not pass")
	}
	if p := a.lastProbes()[id]; p.State != model.ProbeFrozen || p.Fragment {
		t.Fatalf("off: %+v", p)
	}
	plainCondemned := dpi.condemned.Load()
	if plainCondemned == 0 {
		t.Fatal("DPI never saw a whole ClientHello")
	}

	// "auto": frozen plain, works fragmented, remembered, used.
	setFragment(a, "auto")
	if err := a.Connect(""); err != nil {
		t.Fatalf("auto: %v", err)
	}
	p := a.lastProbes()[id]
	if !p.Fragment || !prober.Usable(p.State) || !strings.Contains(p.Reason, "фрагментац") {
		t.Fatalf("auto probe: %+v", p)
	}
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if !c.fragment {
		t.Fatal("connection built without fragmentation")
	}
	before := dpi.condemned.Load()
	n, err := fetchVia(c, testURL, 10*time.Second)
	if err != nil || n != 131072 {
		t.Fatalf("traffic through fragmented connection: %d %v", n, err)
	}
	if dpi.condemned.Load() != before {
		t.Fatalf("the live connection sent a whole ClientHello")
	}
	t.Logf("off: frozen (%d whole ClientHellos caught); auto: %s, fragment=%v, %d bytes through the connection; reason: %s",
		plainCondemned, p.State, p.Fragment, n, p.Reason)
	// Remembered for this network and server.
	a2 := a.lastProbes()[id]
	if !a2.Fragment {
		t.Fatal("not remembered")
	}

	// A broken test address alone must not condemn the server: the independent
	// fallback address decides.
	srv := a.servers("")[0]
	broken := prober.Options{URL: "http://203.0.113.80/hang", StallTimeout: 1500 * time.Millisecond, Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000, Fragment: "auto"}
	alone := a.prober.ProbeWith(context.Background(), broken, []model.Server{srv}, nil)[0]
	if prober.Usable(alone.State) {
		t.Fatalf("broken test host without fallback should look bad, got %+v", alone)
	}
	broken.Fallbacks = []string{testURL}
	withFB := a.prober.ProbeWith(context.Background(), broken, []model.Server{srv}, nil)[0]
	if !prober.Usable(withFB.State) || !strings.Contains(withFB.Reason, "запасной") {
		t.Fatalf("fallback address should clear the server, got %+v", withFB)
	}
	t.Logf("broken test host: alone %s; with fallback %s (%s)", alone.State, withFB.State, withFB.Reason)
}

func setFragment(a *App, v string) {
	a.mu.Lock()
	a.st.Settings.Fragment = v
	a.mu.Unlock()
}
