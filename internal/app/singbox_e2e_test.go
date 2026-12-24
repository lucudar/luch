package app

// Two cores on the fly: a Reality server (Xray) and an AnyTLS server that only sing-box can
// reach (Server.Core == "singbox"), each behind a freezer. The engine connects by real
// traffic, then each time the current server freezes it moves to the other core and back,
// with traffic through the same local proxy ports. Needs XRAY_BIN and SINGBOX_BIN.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/tun"
)

func TestSwitchBetweenXrayAndSingBox(t *testing.T) {
	xbin, sbin := os.Getenv("XRAY_BIN"), os.Getenv("SINGBOX_BIN")
	if xbin == "" || sbin == "" {
		t.Skip("XRAY_BIN and SINGBOX_BIN needed")
	}
	xbin, _ = filepath.Abs(xbin)
	sbin, _ = filepath.Abs(sbin)
	dir := t.TempDir()
	payload := bytes.Repeat([]byte("0123456789abcdef"), 8192)
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := len(payload)
		if v, err := strconv.Atoi(r.URL.Query().Get("bytes")); err == nil && v > 0 && v <= len(payload) {
			n = v
		}
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.Write(payload[:n])
	}))
	defer blob.Close()
	blobPort := blob.Listener.Addr().(interface{ String() string }).String()
	_, bport, _ := strings.Cut(blobPort, ":")
	const testURL = "http://203.0.113.80/blob?bytes=131072"

	certPath, keyPath, tlsCert := selfSigned(t, dir)
	t.Setenv("SSL_CERT_FILE", certPath)
	handshake := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	handshake.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS13}
	handshake.StartTLS()
	defer handshake.Close()
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	pvk := base64.RawURLEncoding.EncodeToString(priv.Bytes())

	// X: Xray Reality.
	portX := freePortT(t)
	startServerCore(t, xbin, map[string]any{"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": portX, "protocol": "vless",
			"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID, "flow": "xtls-rprx-vision"}}},
			"streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
				"target": handshake.Listener.Addr().String(), "serverNames": []string{"localhost"}, "privateKey": pvk, "shortIds": []string{"abcd1234"}}}}},
		"outbounds": []any{freedomTo(blob.Listener.Addr().String())}}, "server-X")
	waitPort(t, portX)
	fx := newFreezer(t, "127.0.0.1:"+strconv.Itoa(portX))

	// S: sing-box AnyTLS with a self-signed certificate (the link turns verification off,
	// which Xray refuses, so the parser picks sing-box).
	portS := freePortT(t)
	bp, _ := strconv.Atoi(bport)
	scfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{"type": "anytls", "tag": "in", "listen": "127.0.0.1", "listen_port": portS,
			"users": []any{map[string]any{"name": "u", "password": "check-pass"}},
			"tls":   map[string]any{"enabled": true, "server_name": "localhost", "certificate_path": certPath, "key_path": keyPath}}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"rules": []any{map[string]any{"inbound": []string{"in"}, "action": "route-options", "override_address": "127.0.0.1", "override_port": bp}}, "final": "direct"},
	}
	b, _ := json.Marshal(scfg)
	sb := &core.SingBox{Dir: filepath.Dir(sbin)}
	if err := sb.Test(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	sinst, err := sb.Runner().Start(context.Background(), b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sinst.Stop()
	waitPort(t, portS)
	fs := newFreezer(t, "127.0.0.1:"+strconv.Itoa(portS))

	links := strings.Join([]string{
		"vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(fx.port()) + "?security=reality&type=tcp&sni=localhost&fp=chrome&pbk=" + pbk + "&sid=abcd1234&flow=xtls-rprx-vision#X-Reality",
		"anytls://check-pass@127.0.0.1:" + strconv.Itoa(fs.port()) + "?sni=localhost&insecure=1#S-AnyTLS",
	}, "\n")
	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	a, err := New(Options{
		DataDir: filepath.Join(dir, "data"), CoreDir: filepath.Dir(xbin), SingBox: sb, Deps: deps, SysProxy: &fakeSys{},
		Probe:   prober.Options{URL: testURL, StallTimeout: 1500 * time.Millisecond, Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000},
		Monitor: 2 * time.Second, MonitorActive: 2 * time.Second, MonitorTick: 500 * time.Millisecond, Recheck: 300 * time.Millisecond,
		NetworkID:    func() string { return "test-net" },
		OpenElevated: func(context.Context, tun.Options) (tun.Elevated, error) { return nil, tun.ErrNeedAdmin },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)
	servers, err := a.ImportText(links)
	if err != nil || len(servers) != 2 {
		t.Fatalf("import: %v %d", err, len(servers))
	}
	byID := map[string]model.Server{}
	for _, s := range a.ListServers("") {
		byID[s.ID] = s
		t.Logf("server %s core=%q unsupported=%q notes=%v", s.Name, s.Core, s.Unsupported, s.Notes)
	}
	if err := a.Connect(""); err != nil {
		t.Fatalf("connect: %v", err)
	}
	conn := func() *connection { a.mu.Lock(); defer a.mu.Unlock(); return a.conn }
	freezerOf := func(id string) *freezer {
		if byID[id].Core == model.CoreSingbox {
			return fs
		}
		return fx
	}
	check := func(round int) model.Server {
		c := conn()
		srv := byID[a.GetStatus().ServerID]
		n, err := fetchVia(c, testURL, 10*time.Second)
		if err != nil || n != 131072 {
			t.Fatalf("round %d: traffic through %s: %d bytes, %v", round, srv.Name, n, err)
		}
		c.mu.Lock()
		hasSB := c.sb != nil
		c.mu.Unlock()
		if hasSB != (srv.Core == model.CoreSingbox) {
			t.Fatalf("round %d: on %s (core %q) but sing-box running = %v", round, srv.Name, srv.Core, hasSB)
		}
		t.Logf("round %d: %s (core %q), 128 KB through the app", round, srv.Name, srv.Core)
		return srv
	}
	cur := check(0)
	for round := 1; round <= 2; round++ {
		fx.frozen.Store(false)
		fs.frozen.Store(false)
		freezerOf(cur.ID).frozen.Store(true)
		t0 := time.Now()
		waitFor(t, "switch to the other core", 60*time.Second, func() bool {
			s := a.GetStatus()
			return s.State == model.StateOn && s.ServerID != "" && s.ServerID != cur.ID
		})
		next := check(round)
		if (next.Core == model.CoreSingbox) == (cur.Core == model.CoreSingbox) {
			t.Fatalf("round %d: switched within the same core: %s -> %s", round, cur.Name, next.Name)
		}
		t.Logf("round %d: left frozen %s for %s in %s", round, cur.Name, next.Name, time.Since(t0).Round(100*time.Millisecond))
		cur = next
	}
	_ = a.Disconnect()
	if c := conn(); c != nil {
		t.Fatal("still connected")
	}
}
