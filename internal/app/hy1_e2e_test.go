package app

// Hysteria 1 (trial) with real cores: an Xray Reality server behind a TCP freezer and a
// sing-box Hysteria 1 server behind a UDP freezer. Auto takes Reality even though Hysteria 1
// works; Hysteria 1 only when Reality freezes; back to Reality when Hysteria 1 freezes. With
// Hysteria 1 the only working server (auto or picked by hand), a freeze must end in an
// error status, never "on" over dead traffic, and the status returns to "on" by itself
// when the server passes traffic again. Needs XRAY_BIN and SINGBOX_BIN.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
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

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/tun"
)

// udpFreezer relays UDP datagrams to a server. When frozen, a client session that has
// already received 16 KB gets nothing more from the server (QUIC freezes the same way TCP
// does under TSPU: the flow goes silent, no reset).
type udpFreezer struct {
	pc     net.PacketConn
	target *net.UDPAddr
	frozen atomic.Bool
	limit  int64
	mu     sync.Mutex
	sess   map[string]*udpSession
}

type udpSession struct {
	up   *net.UDPConn
	sent atomic.Int64
}

func newUDPFreezer(t *testing.T, target string) *udpFreezer {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ta, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	f := &udpFreezer{pc: pc, target: ta, limit: 16 << 10, sess: map[string]*udpSession{}}
	go f.serve()
	t.Cleanup(func() {
		pc.Close()
		f.mu.Lock()
		for _, s := range f.sess {
			s.up.Close()
		}
		f.mu.Unlock()
	})
	return f
}

func (f *udpFreezer) port() int { return f.pc.LocalAddr().(*net.UDPAddr).Port }

func (f *udpFreezer) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		f.mu.Lock()
		s := f.sess[from.String()]
		if s == nil {
			up, err := net.DialUDP("udp", nil, f.target)
			if err != nil {
				f.mu.Unlock()
				continue
			}
			s = &udpSession{up: up}
			f.sess[from.String()] = s
			go f.back(s, from)
		}
		f.mu.Unlock()
		s.up.Write(buf[:n])
	}
}

func (f *udpFreezer) back(s *udpSession, client net.Addr) {
	buf := make([]byte, 65535)
	for {
		n, err := s.up.Read(buf)
		if err != nil {
			return
		}
		if f.frozen.Load() && s.sent.Load() >= f.limit {
			continue // silently dropped
		}
		f.pc.WriteTo(buf[:n], client)
		s.sent.Add(int64(n))
	}
}

func TestHysteria1LastResortAndDeadTraffic(t *testing.T) {
	xbin, sbin := os.Getenv("XRAY_BIN"), os.Getenv("SINGBOX_BIN")
	if xbin == "" || sbin == "" {
		t.Skip("XRAY_BIN and SINGBOX_BIN needed")
	}
	xbin, _ = filepath.Abs(xbin)
	sbin, _ = filepath.Abs(sbin)
	dir := t.TempDir()
	payload := make([]byte, 131072)
	for i := range payload {
		payload[i] = byte(i)
	}
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := len(payload)
		if v, err := strconv.Atoi(r.URL.Query().Get("bytes")); err == nil && v > 0 && v <= len(payload) {
			n = v
		}
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.Write(payload[:n])
	}))
	defer blob.Close()
	_, bport, _ := strings.Cut(blob.Listener.Addr().String(), ":")
	bp, _ := strconv.Atoi(bport)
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

	// X: Xray Reality behind a TCP freezer.
	portX := freePortT(t)
	startServerCore(t, xbin, map[string]any{"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": portX, "protocol": "vless",
			"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID, "flow": "xtls-rprx-vision"}}},
			"streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
				"target": handshake.Listener.Addr().String(), "serverNames": []string{"localhost"}, "privateKey": pvk, "shortIds": []string{"abcd1234"}}}}},
		"outbounds": []any{freedomTo(blob.Listener.Addr().String())}}, "server-X")
	waitPort(t, portX)
	fx := newFreezer(t, "127.0.0.1:"+strconv.Itoa(portX))

	// H: sing-box Hysteria 1 behind a UDP freezer.
	portH := freePortT(t)
	hcfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{"type": "hysteria", "tag": "in", "listen": "127.0.0.1", "listen_port": portH,
			"up_mbps": 200, "down_mbps": 200,
			"users": []any{map[string]any{"name": "u", "auth_str": "hy1-pass"}},
			"tls":   map[string]any{"enabled": true, "server_name": "localhost", "certificate_path": certPath, "key_path": keyPath}}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"rules": []any{map[string]any{"inbound": []string{"in"}, "action": "route-options", "override_address": "127.0.0.1", "override_port": bp}}, "final": "direct"},
	}
	b, _ := json.Marshal(hcfg)
	sb := &core.SingBox{Dir: filepath.Dir(sbin)}
	if err := sb.Test(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	hinst, err := sb.Runner().Start(context.Background(), b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hinst.Stop()
	time.Sleep(300 * time.Millisecond)
	fh := newUDPFreezer(t, "127.0.0.1:"+strconv.Itoa(portH))

	links := strings.Join([]string{
		"vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(fx.port()) + "?security=reality&type=tcp&sni=localhost&fp=chrome&pbk=" + pbk + "&sid=abcd1234&flow=xtls-rprx-vision#X-Reality",
		"hysteria://127.0.0.1:" + strconv.Itoa(fh.port()) + "?auth=hy1-pass&peer=localhost&insecure=1&upmbps=100&downmbps=100#H-Hysteria1",
	}, "\n")
	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, os.ErrNotExist }
	a, err := New(Options{
		DataDir: filepath.Join(dir, "data"), CoreDir: filepath.Dir(xbin), SingBox: sb, Deps: deps, SysProxy: &fakeSys{},
		Probe:   prober.Options{URL: testURL, StallTimeout: 1500 * time.Millisecond, Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000},
		Monitor: 2 * time.Second, MonitorActive: 2 * time.Second, MonitorTick: 500 * time.Millisecond, Recheck: 300 * time.Millisecond,
		DeadRetry:    3 * time.Second,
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
	if _, err := a.ImportText(links); err != nil {
		t.Fatalf("import: %v", err)
	}
	// Hysteria 1 may still be gated in links (trial switch-on lands separately): the engine
	// behaviour is what is tested here, so lift the gate for this test only.
	a.mu.Lock()
	var X, H model.Server
	for i := range a.st.Servers {
		s := &a.st.Servers[i]
		if s.Protocol == "hysteria" {
			if s.Unsupported != "" {
				t.Logf("lifting gate for the test: %s", s.Unsupported)
				s.Unsupported = ""
			}
			H = *s
		} else {
			X = *s
		}
	}
	a.mu.Unlock()
	if H.ID == "" || X.ID == "" || H.Core != model.CoreSingbox {
		t.Fatalf("servers: X=%+v H=%+v", X.ID, H)
	}
	conn := func() *connection { a.mu.Lock(); defer a.mu.Unlock(); return a.conn }
	traffic := func(what string) {
		t.Helper()
		n, err := fetchVia(conn(), testURL, 10*time.Second)
		if err != nil || n != 131072 {
			t.Fatalf("%s: %d bytes, %v", what, n, err)
		}
	}
	on := func(id string) func() bool {
		return func() bool { s := a.GetStatus(); return s.State == model.StateOn && s.ServerID == id }
	}
	// deadShown waits for the error status and then checks it never says "on" while frozen.
	deadShown := func(what string, frozenID string) {
		t.Helper()
		t0 := time.Now()
		waitFor(t, what+": error status", 60*time.Second, func() bool {
			s := a.GetStatus()
			return s.State == model.StateError && s.Step == StepCheck
		})
		st := a.GetStatus()
		t.Logf("%s: error after %s: %q", what, time.Since(t0).Round(100*time.Millisecond), st.Error)
		if conn() == nil {
			t.Fatalf("%s: connection torn down, expected it kept for recovery", what)
		}
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if s := a.GetStatus(); s.State == model.StateOn {
				t.Fatalf("%s: status says on while %s is frozen", what, frozenID)
			}
		}
	}

	// 1. Both work: auto takes Reality, not the (faster on loopback) Hysteria 1.
	if err := a.Connect(""); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if s := a.GetStatus(); s.ServerID != X.ID {
		t.Fatalf("auto picked %s, want Reality (Hysteria 1 is last resort)", s.ServerID)
	}
	traffic("on Reality")
	t.Log("1: auto picked Reality although Hysteria 1 works")

	// 2. Reality freezes: Hysteria 1 is now the only working server, so it is taken.
	fx.frozen.Store(true)
	t0 := time.Now()
	waitFor(t, "switch to Hysteria 1", 60*time.Second, on(H.ID))
	traffic("on Hysteria 1")
	c := conn()
	c.mu.Lock()
	hasSB := c.sb != nil
	c.mu.Unlock()
	if !hasSB {
		t.Fatal("on Hysteria 1 but sing-box is not running")
	}
	t.Logf("2: Reality frozen, moved to Hysteria 1 in %s, 128 KB through sing-box", time.Since(t0).Round(100*time.Millisecond))

	// 3. Hysteria 1 freezes, Reality is back: leave for Reality.
	fx.frozen.Store(false)
	fh.frozen.Store(true)
	t0 = time.Now()
	waitFor(t, "leave frozen Hysteria 1", 60*time.Second, on(X.ID))
	traffic("back on Reality")
	t.Logf("3: Hysteria 1 frozen, back on Reality in %s", time.Since(t0).Round(100*time.Millisecond))

	// 4. Auto, nothing but Hysteria 1, and it freezes: reconnect once, then an error status.
	fh.frozen.Store(false)
	fx.frozen.Store(true)
	waitFor(t, "auto to Hysteria 1 again", 60*time.Second, on(H.ID))
	traffic("on Hysteria 1 (auto)")
	fh.frozen.Store(true)
	deadShown("4 auto, no replacement", "Hysteria 1")
	fh.frozen.Store(false)
	t0 = time.Now()
	waitFor(t, "status back to on after Hysteria 1 recovers", 60*time.Second, on(H.ID))
	traffic("Hysteria 1 recovered (auto)")
	t.Logf("4: auto: dead traffic shown as error, back on by itself in %s", time.Since(t0).Round(100*time.Millisecond))

	// 5. Hysteria 1 picked by hand: never replaced, even with Reality working; a freeze
	// ends in an error status, and recovery brings "on" back.
	fx.frozen.Store(false)
	if err := a.Connect(H.ID); err != nil {
		t.Fatalf("manual connect: %v", err)
	}
	traffic("manual Hysteria 1")
	fh.frozen.Store(true)
	deadShown("5 manual", "Hysteria 1")
	if s := a.GetStatus(); s.ServerID != H.ID {
		t.Fatalf("manual server replaced by %s", s.ServerID)
	}
	fh.frozen.Store(false)
	waitFor(t, "manual Hysteria 1 back on", 60*time.Second, on(H.ID))
	traffic("manual Hysteria 1 recovered")
	t.Log("5: manual Hysteria 1 kept, dead traffic shown as error, recovered")

	_ = a.Disconnect()
	if conn() != nil {
		t.Fatal("still connected")
	}
}
