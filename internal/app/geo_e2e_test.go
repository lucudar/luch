package app

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/tun"
)

// First start without routing databases: the client connects on the no-database policy,
// tells the person (Status.notice), downloads geoip.dat/geosite.dat through its own tunnel,
// accepts them only after `xray run -test`, and restarts with the full profile.
// Needs XRAY_BIN and XRAY_GEO_DIR (roscomvpn geoip.dat + geosite.dat).
func TestFirstRunGeoThroughTunnel(t *testing.T) {
	a, gdir, geoHits, _ := geoLab(t, 2)
	if a == nil {
		return
	}
	var mu sync.Mutex
	var notices []string
	a.opt.Emit = func(ev string, d any) {
		mu.Lock()
		defer mu.Unlock()
		if s, ok := d.(model.Status); ok && (len(notices) == 0 || notices[len(notices)-1] != s.Notice) {
			notices = append(notices, s.Notice)
		}
	}
	if err := a.Connect(""); err != nil {
		t.Fatal(err)
	}
	if n := a.GetStatus().Notice; !strings.Contains(n, "Геобазы ещё не загружены") {
		t.Fatalf("first run: want a notice, got %q", n)
	}
	a.mu.Lock()
	first := a.conn
	a.mu.Unlock()
	waitFor(t, "databases downloaded (after two failed tries) and profile applied", 60*time.Second, func() bool {
		s := a.GetStatus()
		return geoReady(gdir) && s.Notice == "" && s.State == model.StateOn
	})
	if geoHits.Load() < 2 {
		t.Fatalf("databases were not fetched through the tunnel")
	}
	retries := 0
	for _, l := range a.GetLogs(0) {
		if strings.Contains(l, "базы не скачались (попытка") {
			retries++
		}
	}
	if retries != 2 {
		t.Fatalf("want 2 logged retries, got %d:\n%s", retries, strings.Join(a.GetLogs(0), "\n"))
	}
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	c.mu.Lock()
	ready := c.geoReady
	c.mu.Unlock()
	if c != first || !ready {
		t.Fatal("profile must be applied on the same connection, without reconnecting")
	}
	if n, err := fetchVia(c, "http://8.8.4.4/blob", 10*time.Second); err != nil || n != 131072 {
		t.Fatalf("traffic with the full profile: %d %v", n, err)
	}
	mu.Lock()
	t.Logf("notices: %q", notices)
	mu.Unlock()
}

// While the databases cannot be downloaded the client keeps trying; Disconnect stops it.
func TestGeoRetriesStopOnDisconnect(t *testing.T) {
	a, gdir, _, datReqs := geoLab(t, 1<<30)
	if a == nil {
		return
	}
	if err := a.Connect(""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "three download attempts", 30*time.Second, func() bool { return datReqs.Load() >= 3 })
	if a.GetStatus().Notice == "" {
		t.Fatal("notice must stay while the databases are missing")
	}
	a.Disconnect()
	n := datReqs.Load()
	time.Sleep(2 * time.Second)
	if datReqs.Load() != n {
		t.Fatalf("downloads went on after Disconnect: %d -> %d", n, datReqs.Load())
	}
	if geoReady(gdir) {
		t.Fatal("no databases expected")
	}
}

// geoLab: a Reality server whose freedom outbound sends everything to a local origin that
// answers the first failFirst database requests with 503. Returns nil when XRAY_BIN or
// XRAY_GEO_DIR is not set.
func geoLab(t *testing.T, failFirst int64) (*App, string, *atomic.Int64, *atomic.Int64) {
	bin, geo := os.Getenv("XRAY_BIN"), os.Getenv("XRAY_GEO_DIR")
	if bin == "" || geo == "" {
		t.Skip("XRAY_BIN and XRAY_GEO_DIR needed")
		return nil, "", nil, nil
	}
	bin, _ = filepath.Abs(bin)
	dir := t.TempDir()
	geoip, err1 := os.ReadFile(filepath.Join(geo, "geoip.dat"))
	geosite, err2 := os.ReadFile(filepath.Join(geo, "geosite.dat"))
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	var geoHits, datReqs atomic.Int64
	var failLeft atomic.Int64
	failLeft.Store(failFirst)
	payload := make([]byte, 131072)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".dat") {
			datReqs.Add(1)
			if failLeft.Add(-1) >= 0 {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
		}
		switch r.URL.Path {
		case "/geoip.dat":
			geoHits.Add(1)
			w.Write(geoip)
		case "/geosite.dat":
			geoHits.Add(1)
			w.Write(geosite)
		case "/blob":
			w.Write(payload)
		default:
			http.NotFound(w, r) // no .sha256 published: the xray -test check decides
		}
	}))
	t.Cleanup(origin.Close)

	_, _, cert := selfSigned(t, dir)
	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	hs.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	hs.StartTLS()
	t.Cleanup(hs.Close)
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	port := freePortT(t)
	startServerCore(t, bin, map[string]any{
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID, "flow": "xtls-rprx-vision"}}},
			"streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
				"target": hs.Listener.Addr().String(), "serverNames": []string{"localhost"},
				"privateKey": base64.RawURLEncoding.EncodeToString(priv.Bytes()), "shortIds": []string{"abcd"}}}}},
		"outbounds": []any{freedomTo(origin.Listener.Addr().String())}}, "server")
	waitPort(t, port)

	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) {
		// Public-looking addresses: only reachable through the VPN server, which
		// redirects everything to the local origin.
		return GeoURLs{GeoIP: "http://8.8.4.4/geoip.dat", GeoSite: "http://8.8.4.4/geosite.dat"}, nil
	}
	a, err := New(Options{DataDir: filepath.Join(dir, "data"), CoreDir: filepath.Dir(bin), Deps: deps, SysProxy: &fakeSys{},
		Probe:        prober.Options{URL: "http://8.8.4.4/blob", StallTimeout: 2 * time.Second, Timeout: 10 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000},
		Monitor:      time.Hour,
		GeoRetry:     []time.Duration{300 * time.Millisecond, 600 * time.Millisecond},
		NetworkID:    func() string { return "geo-net" },
		OpenElevated: func(context.Context, tun.Options) (tun.Elevated, error) { return nil, tun.ErrNeedSetup },
	})
	if err != nil {
		t.Fatal(err)
	}
	Startup(a)
	t.Cleanup(func() { Shutdown(a) })
	link := "vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(port) + "?security=reality&type=tcp&sni=localhost&fp=chrome&pbk=" + pbk + "&sid=abcd&flow=xtls-rprx-vision#Geo"
	if _, err := a.ImportText(link); err != nil {
		t.Fatal(err)
	}
	return a, a.geoDir(a.profileFor("")), &geoHits, &datReqs
}
