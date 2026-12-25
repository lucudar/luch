package app

// End-to-end test of the engine against local Xray servers (no foreign keys, no internet):
//
//	subscription (local HTTP) -> AddSubscription -> Connect("") picks by real traffic ->
//	traffic flows through server A (Reality) -> A starts freezing every connection after
//	16 KB (like TSPU) -> the monitor sees "frozen" twice -> the engine switches by itself,
//	preferring B (XHTTP+TLS, another family) over C (Reality, same family as A) ->
//	traffic flows again; a simulated core crash with the kill switch on closes and reopens
//	the network; Disconnect restores everything.
//
// Needs XRAY_BIN (path to xray v26.12.22). XRAY_GEO_DIR (roscomvpn geoip.dat/geosite.dat)
// enables the first-run step: connect without databases, download them through the tunnel,
// then apply the profile.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/sysproxy"
	"luch/internal/tun"
)

const testUUID = "22222222-2222-4222-8222-222222222222"

// freezer is a TCP relay in front of a server. When frozen, every connection stops
// delivering server->client data after 16 KB but stays open: the TSPU freeze.
type freezer struct {
	ln     net.Listener
	target string
	frozen atomic.Bool
	// dpiHello: a connection whose first client segment carries a whole TLS ClientHello
	// (>= 300 bytes, record type 0x16) is condemned to the 16 KB freeze, like DPI that
	// reads the SNI from one segment. A fragmented ClientHello passes.
	dpiHello  atomic.Bool
	condemned atomic.Int64
	down      atomic.Int64 // server->client bytes delivered
	conns     atomic.Int64
	limit     int64
	stopOnce  sync.Once
}

func newFreezer(t *testing.T, target string) *freezer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &freezer{ln: ln, target: target, limit: 16 << 10}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *freezer) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *freezer) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.conns.Add(1)
		go func() {
			defer c.Close()
			s, err := net.Dial("tcp", f.target)
			if err != nil {
				return
			}
			defer s.Close()
			var doomed atomic.Bool
			go func() {
				if f.dpiHello.Load() {
					first := make([]byte, 16<<10)
					n, err := c.Read(first)
					if n >= 300 && first[0] == 0x16 {
						doomed.Store(true)
						f.condemned.Add(1)
					}
					if n > 0 {
						s.Write(first[:n])
					}
					if err != nil {
						s.(*net.TCPConn).CloseWrite()
						return
					}
				}
				io.Copy(s, c)
				s.(*net.TCPConn).CloseWrite()
			}()
			buf := make([]byte, 4096)
			var sent int64
			for {
				n, err := s.Read(buf)
				if n > 0 {
					chunk := buf[:n]
					if f.frozen.Load() || doomed.Load() {
						if sent >= f.limit {
							// Hold the connection open and silent, like the real freeze.
							io.Copy(io.Discard, s)
							time.Sleep(time.Minute)
							return
						}
						if sent+int64(n) > f.limit {
							chunk = chunk[:f.limit-sent]
						}
					}
					w, werr := c.Write(chunk)
					sent += int64(w)
					f.down.Add(int64(w))
					if werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

type fakeSys struct {
	mu       sync.Mutex
	set      int
	restored int
	active   bool
}

func (f *fakeSys) Set(c sysproxy.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set++
	f.active = true
	return nil
}
func (f *fakeSys) Restore() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restored++
	f.active = false
	return nil
}
func (f *fakeSys) Recover() error { return nil }

func (f *fakeSys) counts() (set, restored int, active bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.set, f.restored, f.active
}

type recGuard struct {
	mu      sync.Mutex
	blocks  int
	unblock int
	on      bool
}

func (g *recGuard) Block() error   { g.mu.Lock(); g.blocks++; g.on = true; g.mu.Unlock(); return nil }
func (g *recGuard) Unblock() error { g.mu.Lock(); g.unblock++; g.on = false; g.mu.Unlock(); return nil }
func (g *recGuard) Blocked() bool  { g.mu.Lock(); defer g.mu.Unlock(); return g.on }

func startServerCore(t *testing.T, bin string, cfg map[string]any, name string) func() {
	t.Helper()
	b, _ := json.Marshal(cfg)
	x := &core.Xray{Dir: filepath.Dir(bin)}
	if err := x.Test(context.Background(), b); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var mu sync.Mutex
	var lines []string
	inst, err := x.Runner().Start(context.Background(), b, func(l string) { mu.Lock(); lines = append(lines, l); mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			inst.Stop()
			if t.Failed() {
				mu.Lock()
				t.Logf("%s output:\n%s", name, strings.Join(lines, "\n"))
				mu.Unlock()
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func waitPort(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("port %d did not open", port)
}

func freePortT(t *testing.T) int {
	p, err := prober.FreePorts(1)
	if err != nil {
		t.Fatal(err)
	}
	return p[0]
}

func selfSigned(t *testing.T, dir string) (certPath, keyPath string, cert tls.Certificate) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	cp := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kp := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certPath, cp, 0o600)
	os.WriteFile(keyPath, kp, 0o600)
	cert, _ = tls.X509KeyPair(cp, kp)
	return
}

// freedomTo sends everything a server receives to the local blob server; v26.12.22 blocks
// private targets on server inbounds unless the firewall allows them.
func freedomTo(blobAddr string) map[string]any {
	return map[string]any{"protocol": "freedom", "settings": map[string]any{
		"redirect": blobAddr,
		"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
	}}
}

// fetchVia downloads url through the app's SOCKS port and returns the byte count.
func fetchVia(c *connection, url string, timeout time.Duration) (int64, error) {
	var auth *proxy.Auth
	if c.user != "" {
		auth = &proxy.Auth{User: c.user, Password: c.pass}
	}
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", c.socksPort), auth, &net.Dialer{})
	if err != nil {
		return 0, err
	}
	hc := &http.Client{Timeout: timeout, Transport: &http.Transport{DialContext: d.(proxy.ContextDialer).DialContext, DisableKeepAlives: true}}
	resp, err := hc.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return io.Copy(io.Discard, resp.Body)
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for: %s", what)
}

func TestEndToEndFreezeAndAutoSwitch(t *testing.T) { endToEndFreeze(t, "") }

// The same on luch-core (LUCH_CORE_BIN): the automatic switch is applied in place (the same
// process), a crash still restarts the core with the network closed by the kill switch.
func TestEndToEndFreezeAndAutoSwitchLuchCore(t *testing.T) {
	if os.Getenv("LUCH_CORE_BIN") == "" {
		t.Skip("LUCH_CORE_BIN not set")
	}
	endToEndFreeze(t, "luch")
}

func endToEndFreeze(t *testing.T, engine string) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set: end-to-end test needs xray v26.12.22")
	}
	bin, _ = filepath.Abs(bin)
	var luchOpt *core.Luch
	if engine == "luch" {
		lbin, _ := filepath.Abs(os.Getenv("LUCH_CORE_BIN"))
		luchOpt = &core.Luch{Dir: filepath.Dir(lbin)}
	}
	dir := t.TempDir()

	// Test payload: any URL a server receives goes to this blob server (redirect), so the
	// client can ask for a public address, which the client routes through the VPN.
	payload := bytes.Repeat([]byte("0123456789abcdef"), 8192) // 128 KB
	var blobHits atomic.Int64
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobHits.Add(1)
		n := len(payload)
		if v, err := strconv.Atoi(r.URL.Query().Get("bytes")); err == nil && v > 0 && v <= len(payload) {
			n = v
		}
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.Write(payload[:n])
	}))
	defer blob.Close()
	blobAddr := blob.Listener.Addr().String()
	const testURL = "http://203.0.113.80/blob?bytes=131072" // TEST-NET-3: never a real host; servers redirect it

	certPath, keyPath, tlsCert := selfSigned(t, dir)
	// Client cores trust our local CA through SSL_CERT_FILE (Go's crypto/x509 on Linux).
	t.Setenv("SSL_CERT_FILE", certPath)
	handshake := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	handshake.EnableHTTP2 = true
	handshake.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS13}
	handshake.StartTLS()
	defer handshake.Close()
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	pvk := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	reality := func(port int, sid string) map[string]any {
		return map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID, "flow": "xtls-rprx-vision"}}},
			"streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
				"target": handshake.Listener.Addr().String(), "serverNames": []string{"localhost"}, "privateKey": pvk, "shortIds": []string{sid}}}}
	}

	// Server A: Reality, reached through the freezer. Up from the start.
	portA := freePortT(t)
	startServerCore(t, bin, map[string]any{"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{reality(portA, "aaaa1111")}, "outbounds": []any{freedomTo(blobAddr)}}, "server-A")
	waitPort(t, portA)
	frz := newFreezer(t, "127.0.0.1:"+strconv.Itoa(portA))

	// Servers B (XHTTP+TLS) and C (Reality, same family as A): down at first.
	portB, portC := freePortT(t), freePortT(t)

	link := func(s string) string { return s }
	subText := strings.Join([]string{
		link("vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(frz.port()) + "?security=reality&type=tcp&sni=localhost&fp=chrome&pbk=" + pbk + "&sid=aaaa1111&flow=xtls-rprx-vision#A-Reality"),
		link("vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(portB) + "?security=tls&type=xhttp&sni=localhost&path=%2Fx#B-XHTTP"),
		link("vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(portC) + "?security=reality&type=tcp&sni=localhost&fp=chrome&pbk=" + pbk + "&sid=cccc3333&flow=xtls-rprx-vision#C-Reality"),
	}, "\n")
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("profile-title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Тестовая")))
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(subText))))
	}))
	defer subSrv.Close()

	var evMu sync.Mutex
	var steps []string
	var probesSeen []model.Probe
	sys := &fakeSys{}
	guard := &recGuard{}
	deps := RealDeps()
	// Geo databases are covered by TestFirstRunGeo; here the client stays on the
	// no-database policy.
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, fmt.Errorf("test: geo off") }
	a, err := New(Options{
		DataDir:       filepath.Join(dir, "data"),
		CoreDir:       filepath.Dir(bin),
		Deps:          deps,
		SysProxy:      sys,
		Probe:         prober.Options{URL: testURL, StallTimeout: 1500 * time.Millisecond, Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000},
		Monitor:       2 * time.Second,
		MonitorActive: 2 * time.Second,
		MonitorTick:   500 * time.Millisecond,
		Recheck:       300 * time.Millisecond,
		Emit: func(ev string, data any) {
			evMu.Lock()
			defer evMu.Unlock()
			switch v := data.(type) {
			case model.Status:
				if len(steps) == 0 || steps[len(steps)-1] != v.State+": "+v.Step {
					steps = append(steps, v.State+": "+v.Step)
				}
			case model.Probe:
				probesSeen = append(probesSeen, v)
			}
		},
		NetworkID: func() string { return "test-net" },
		OpenElevated: func(ctx context.Context, o tun.Options) (tun.Elevated, error) {
			return nil, tun.ErrNeedSetup
		},
		IsAdmin: func() bool { return false },
		Luch:    luchOpt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)

	// 1. Paste the subscription.
	sub, err := a.AddSubscription(subSrv.URL + "/sub")
	if err != nil {
		t.Fatalf("AddSubscription: %v", err)
	}
	servers := a.ListServers(sub.ID)
	if len(servers) != 3 {
		t.Fatalf("want 3 servers, got %d", len(servers))
	}
	for _, s := range servers {
		if len(s.Outbound) != 0 || len(s.FullConfig) != 0 {
			t.Fatalf("ListServers hands keys to the UI: %s", s.Name)
		}
	}
	byName := map[string]model.Server{}
	for _, s := range servers {
		if s.Unsupported != "" {
			t.Fatalf("%s unsupported: %s", s.Name, s.Unsupported)
		}
		byName[s.Name] = s
	}
	t.Logf("subscription %q: %d servers", sub.Name, len(servers))
	// Xray verifies TLS against its own roots, so B is told to trust our local CA, the
	// same way the xrayconf traffic test does (verification stays on, no allowInsecure).
	a.mu.Lock()
	for i := range a.st.Servers {
		if a.st.Servers[i].Name != "B-XHTTP" {
			continue
		}
		var ob map[string]any
		json.Unmarshal(a.st.Servers[i].Outbound, &ob)
		ss := ob["streamSettings"].(map[string]any)
		ts, _ := ss["tlsSettings"].(map[string]any)
		if ts == nil {
			ts = map[string]any{}
			ss["tlsSettings"] = ts
		}
		ts["certificates"] = []any{map[string]any{"usage": "verify", "certificateFile": certPath}}
		a.st.Servers[i].Outbound, _ = json.Marshal(ob)
		byName["B-XHTTP"] = a.st.Servers[i]
	}
	a.mu.Unlock()

	// TUN without rights is a question to the person, not an error, and nothing starts.
	st := a.GetSettings()
	st.Mode = "tun"
	a.mu.Lock()
	a.st.Settings = st
	a.mu.Unlock()
	if err := a.Connect("srv-x"); err != nil {
		t.Fatalf("TUN without rights: want no error, got %v", err)
	}
	if s := a.GetStatus(); !s.NeedAdmin || s.State != model.StateOff || s.Error != "" || s.ServerID != "srv-x" {
		t.Fatalf("TUN without rights: want needAdmin and off, got %+v", s)
	}
	if err := a.RestartAsAdmin(""); err == nil || !strings.Contains(err.Error(), "не поддерживается") {
		t.Fatalf("restart as admin without a relauncher: %v", err)
	}
	st.Mode = "proxy"
	st.Engine = engine
	a.mu.Lock()
	a.st.Settings = st
	a.mu.Unlock()

	// 2. Auto connect: only A works, so A is chosen by real traffic.
	t0 := time.Now()
	if err := a.Connect(""); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Logf("connected in %s", time.Since(t0).Round(time.Millisecond))
	if got := a.GetStatus(); got.State != model.StateOn || got.ServerID != byName["A-Reality"].ID {
		t.Fatalf("want on via A, got %+v", got)
	}
	lp := a.lastProbes()
	if lp[byName["B-XHTTP"].ID].State != model.ProbeDown && lp[byName["B-XHTTP"].ID].State != model.ProbeBlocked {
		t.Fatalf("B should be down, got %+v", lp[byName["B-XHTTP"].ID])
	}
	if set, _, _ := sys.counts(); set != 1 {
		t.Fatalf("system proxy set %d times", set)
	}
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()

	before := frz.down.Load()
	n, err := fetchVia(c, testURL, 10*time.Second)
	if err != nil || n != 131072 {
		t.Fatalf("traffic via A: %d bytes, %v", n, err)
	}
	if frz.down.Load()-before < 131072 {
		t.Fatalf("traffic did not go through server A")
	}
	t.Logf("real traffic through A: %d bytes", n)

	// Counters arrive from the stats API.
	waitFor(t, "traffic counters", 5*time.Second, func() bool { return a.GetStatus().DownTotal > 100000 })

	// 3. Bring up B and C, then A starts freezing after 16 KB.
	cpath, kpath := certPath, keyPath
	startServerCore(t, bin, map[string]any{"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{"listen": "127.0.0.1", "port": portB, "protocol": "vless",
				"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID}}},
				"streamSettings": map[string]any{"network": "xhttp", "security": "tls", "xhttpSettings": map[string]any{"path": "/x"},
					"tlsSettings": map[string]any{"certificates": []any{map[string]any{"certificateFile": cpath, "keyFile": kpath}}}}},
			reality(portC, "cccc3333"),
		},
		"outbounds": []any{freedomTo(blobAddr)}}, "server-BC")
	waitPort(t, portB)
	waitPort(t, portC)
	c.mu.Lock()
	instA := c.inst
	c.mu.Unlock()
	if _, hot := instA.(core.Applier); hot != (engine == "luch") {
		t.Fatalf("engine %q runs %T", engine, instA)
	}
	frz.frozen.Store(true)
	freezeAt := time.Now()

	// A real download through the client now stalls at ~16 KB.
	n, err = fetchVia(c, testURL, 3*time.Second)
	if err == nil && n == 131072 {
		t.Fatalf("freeze did not affect traffic")
	}
	t.Logf("during freeze a download got %d bytes then stalled (%v)", n, err)

	// 4. The engine notices and leaves A on its own, to B (another family), not C.
	waitFor(t, "automatic switch away from A", 60*time.Second, func() bool {
		s := a.GetStatus()
		return s.State == model.StateOn && s.ServerID != byName["A-Reality"].ID
	})
	took := time.Since(freezeAt).Round(time.Millisecond)
	got := a.GetStatus()
	if got.ServerID != byName["B-XHTTP"].ID {
		t.Fatalf("want switch to B (other transport family), got %s; probes: %+v", got.ServerID, a.lastProbes())
	}
	pa := a.lastProbes()[byName["A-Reality"].ID]
	if pa.State != model.ProbeFrozen || pa.Bytes < 8<<10 || pa.Bytes > 17<<10 {
		t.Fatalf("A should be frozen at ~16 KB, got %+v", pa)
	}
	pc := a.lastProbes()[byName["C-Reality"].ID]
	pb := a.lastProbes()[byName["B-XHTTP"].ID]
	t.Logf("probes after switch: B %s %d kbit/s first byte %d ms; C %s %d kbit/s first byte %d ms", pb.State, pb.Kbps, pb.FirstByteMs, pc.State, pc.Kbps, pc.FirstByteMs)
	if pc.State != model.ProbeOK {
		t.Fatalf("C should work (it was the same-family fallback), got %+v", pc)
	}
	t.Logf("switched to B in %s; A: %s (%d bytes: %s); C: %s", took, pa.State, pa.Bytes, pa.Reason, pc.State)
	c.mu.Lock()
	sameCore := c.inst == instA
	c.mu.Unlock()
	if engine == "luch" && !sameCore {
		t.Fatal("luch-core: the automatic switch started a new core process")
	}

	beforeA := frz.down.Load()
	n, err = fetchVia(c, testURL, 10*time.Second)
	if err != nil || n != 131072 {
		t.Fatalf("traffic after switch: %d, %v", n, err)
	}
	if frz.down.Load()-beforeA > 32<<10 {
		t.Fatalf("traffic after switch still went through A")
	}
	if set, restored, _ := sys.counts(); set != 1 || restored != 0 {
		t.Fatalf("system proxy should be untouched by a switch: set=%d restored=%d", set, restored)
	}
	t.Logf("real traffic through B: %d bytes", n)

	// 5. Core crash with the kill switch on: network closed until the core is back.
	a.mu.Lock()
	a.st.Settings.KillSwitch = true
	a.mu.Unlock()
	var sawBlocked atomic.Bool
	stopWatch := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopWatch:
				return
			default:
			}
			if a.GetStatus().NetBlocked {
				sawBlocked.Store(true)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	crashCore(t, inst)
	waitFor(t, "restart after crash", 20*time.Second, func() bool {
		s := a.GetStatus()
		c.mu.Lock()
		changed := c.inst != nil && c.inst != inst
		c.mu.Unlock()
		return s.State == model.StateOn && changed && !s.NetBlocked
	})
	close(stopWatch)
	if !sawBlocked.Load() {
		t.Fatalf("kill switch: network was never reported closed during the restart")
	}
	if _, restored, _ := sys.counts(); restored != 0 {
		t.Fatalf("kill switch on: system proxy must stay pointed at us, restored=%d", restored)
	}
	if n, err := fetchVia(c, testURL, 10*time.Second); err != nil || n != 131072 {
		t.Fatalf("traffic after crash restart: %d, %v", n, err)
	}
	t.Logf("crash with kill switch: network closed, core restarted, traffic back")

	// 6. Crash without the kill switch: system proxy restored at once, set again after.
	a.mu.Lock()
	a.st.Settings.KillSwitch = false
	a.mu.Unlock()
	c.mu.Lock()
	inst = c.inst
	c.mu.Unlock()
	crashCore(t, inst)
	waitFor(t, "restart after crash without kill switch", 20*time.Second, func() bool {
		s := a.GetStatus()
		c.mu.Lock()
		changed := c.inst != nil && c.inst != inst
		c.mu.Unlock()
		return s.State == model.StateOn && changed
	})
	waitFor(t, "system proxy set again", 5*time.Second, func() bool { set, _, _ := sys.counts(); return set == 2 })
	if set, restored, _ := sys.counts(); restored != 1 || set != 2 {
		t.Fatalf("without kill switch: want proxy restored then set again, got set=%d restored=%d", set, restored)
	}

	// 7. Disconnect: everything off, network open, system proxy restored.
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if s := a.GetStatus(); s.State != model.StateOff || s.NetBlocked {
		t.Fatalf("after disconnect: %+v", s)
	}
	if _, _, active := sys.counts(); active {
		t.Fatalf("system proxy left on")
	}
	if _, err := fetchVia(c, testURL, 2*time.Second); err == nil {
		t.Fatalf("SOCKS port still answers after disconnect")
	}
	_ = guard

	// Diagnostics carry no keys.
	path, err := a.ExportDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	diag, _ := os.ReadFile(path)
	for _, secret := range []string{testUUID, pbk, subSrv.URL, "127.0.0.1:" + strconv.Itoa(portB)} {
		if bytes.Contains(diag, []byte(secret)) {
			t.Fatalf("diagnostics leak %q", secret)
		}
	}
	for _, l := range a.GetLogs(0) {
		if strings.Contains(l, testUUID) || strings.Contains(l, subSrv.URL) {
			t.Fatalf("log leaks a secret: %s", l)
		}
	}
	evMu.Lock()
	t.Logf("status steps:\n  %s", strings.Join(steps, "\n  "))
	evMu.Unlock()

	// The state file holds keys: 0600 on Unix, DPAPI-encrypted on Windows.
	Shutdown(a)
	raw, err := os.ReadFile(filepath.Join(dir, "data", "state.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if bytes.Contains(raw, []byte(testUUID)) || !bytes.HasPrefix(raw, []byte("LUCH1\n")) {
			t.Fatalf("state file not DPAPI-encrypted")
		}
	} else if fi, _ := os.Stat(filepath.Join(dir, "data", "state.dat")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode: %v", fi.Mode())
	}
}

// crashCore kills the core process the way a crash would (SIGKILL), bypassing Stop.
func crashCore(t *testing.T, inst core.Instance) {
	t.Helper()
	pid := pidOf(inst)
	if pid == 0 {
		t.Fatal("no pid")
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil { // SIGKILL on Linux, TerminateProcess on Windows
		t.Fatal(err)
	}
}

func pidOf(i core.Instance) int { return core.PID(i) }
