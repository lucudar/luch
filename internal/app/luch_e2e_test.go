package app

// luch-core end to end on local servers (no internet): a server switch and a route change
// are applied in place (same process, the direct connection survives, the connection
// through the old server is cut at once, new traffic goes through the new server), the
// engine can be switched to xray.exe and back, Disconnect stops the core.
//
// Needs XRAY_BIN (xray v26.12.22, for the local servers and the "xray" engine) and
// LUCH_CORE_BIN (luch-core built from luch-core/, placed next to xray in the same folder
// or anywhere: Options.Luch points at it).

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/tun"
)

func socksDial(c *connection, addr string) (net.Conn, error) {
	var auth *proxy.Auth
	if c.user != "" {
		auth = &proxy.Auth{User: c.user, Password: c.pass}
	}
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", c.socksPort), auth, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		return nil, err
	}
	return d.Dial("tcp", addr)
}

func echoRound(conn net.Conn, msg string) error {
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte(msg)); err != nil {
		return err
	}
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, b); err != nil {
		return err
	}
	if string(b) != msg {
		return fmt.Errorf("echo %q", b)
	}
	return nil
}

// closedSoon: the connection is cut (read fails, not a timeout) within d.
func closedSoon(conn net.Conn, d time.Duration) bool {
	conn.SetReadDeadline(time.Now().Add(d))
	_, err := conn.Read(make([]byte, 1))
	if err == nil {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return true
}

func TestLuchCoreSwitchInPlace(t *testing.T) {
	bin, lbin := os.Getenv("XRAY_BIN"), os.Getenv("LUCH_CORE_BIN")
	if bin == "" || lbin == "" {
		t.Skip("XRAY_BIN and LUCH_CORE_BIN not set")
	}
	bin, _ = filepath.Abs(bin)
	lbin, _ = filepath.Abs(lbin)
	dir := t.TempDir()
	payload := bytes.Repeat([]byte("luch"), 16384) // 64 KB
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.Write(payload)
	}))
	defer blob.Close()
	const testURL = "http://203.0.113.81/blob"
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	server := func(name string) (*freezer, string) {
		port := freePortT(t)
		startServerCore(t, bin, map[string]any{"log": map[string]any{"loglevel": "warning"},
			"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
				"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID}}}}},
			"outbounds": []any{freedomTo(blob.Listener.Addr().String())}}, "server-"+name)
		waitPort(t, port)
		relay := newFreezer(t, "127.0.0.1:"+strconv.Itoa(port)) // counts what goes through
		return relay, "vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(relay.port()) + "?type=tcp&security=none#" + name
	}
	relayA, linkA := server("A")
	relayB, linkB := server("B")

	var logMu sync.Mutex
	var logs []string
	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, fmt.Errorf("test: geo off") }
	a, err := New(Options{
		DataDir: filepath.Join(dir, "data"), CoreDir: filepath.Dir(bin), Deps: deps,
		Luch:     &core.Luch{Dir: filepath.Dir(lbin)},
		SysProxy: &fakeSys{},
		Probe:    prober.Options{URL: testURL, Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000},
		Monitor:  time.Hour, MonitorActive: time.Hour,
		Emit: func(ev string, data any) {
			if l, ok := data.(string); ok && ev == EventLog {
				logMu.Lock()
				logs = append(logs, l)
				logMu.Unlock()
			}
		},
		NetworkID:    func() string { return "test-net" },
		OpenElevated: func(ctx context.Context, o tun.Options) (tun.Elevated, error) { return nil, tun.ErrNeedSetup },
		IsAdmin:      func() bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)
	ss, err := a.ImportText(linkA + "\n" + linkB)
	if err != nil || len(ss) != 2 {
		t.Fatalf("import: %d %v", len(ss), err)
	}
	idA, idB := ss[0].ID, ss[1].ID
	st := a.GetSettings()
	st.Mode, st.Engine = "proxy", "luch"
	if err := a.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	conn := func() *connection { a.mu.Lock(); defer a.mu.Unlock(); return a.conn }
	inst := func() core.Instance {
		c := conn()
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.inst
	}
	onVia := func(id string) {
		t.Helper()
		waitFor(t, "on via "+id, 30*time.Second, func() bool {
			s := a.GetStatus()
			return s.State == model.StateOn && s.ServerID == id
		})
	}
	t0 := time.Now()
	if err := a.Connect(idA); err != nil {
		t.Fatal(err)
	}
	onVia(idA)
	t.Logf("luch-core: connected in %s", time.Since(t0).Round(time.Millisecond))
	first := inst()
	if _, ok := first.(core.Applier); !ok {
		t.Fatalf("engine luch did not start luch-core: %T", first)
	}
	pid := core.PID(first)
	if n, err := fetchVia(conn(), testURL, 10*time.Second); err != nil || n != int64(len(payload)) || relayA.down.Load() < int64(len(payload)) {
		t.Fatalf("traffic via A: %d %v (relay A %d)", n, err, relayA.down.Load())
	}
	direct, err := socksDial(conn(), echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if err := echoRound(direct, "before"); err != nil {
		t.Fatal(err)
	}
	viaA, err := socksDial(conn(), "203.0.113.81:80")
	if err != nil {
		t.Fatal(err)
	}
	defer viaA.Close()
	// An unfinished request: the flow is routed (after sniffing) and open through A.
	viaA.Write([]byte("GET /blob HTTP/1.1\r\nHost: 203.0.113.81\r\n"))
	waitFor(t, "flow through A", 5*time.Second, func() bool { return relayA.conns.Load() >= 2 })

	// 1. A click on another server: in place.
	t0 = time.Now()
	if err := a.Connect(idB); err != nil {
		t.Fatal(err)
	}
	onVia(idB)
	t.Logf("luch-core: switched A -> B in %s", time.Since(t0).Round(time.Millisecond))
	if inst() != first || core.PID(inst()) != pid {
		t.Fatal("switch started a new core process")
	}
	if err := echoRound(direct, "after switch"); err != nil {
		t.Fatalf("direct connection cut by the switch: %v", err)
	}
	if !closedSoon(viaA, 3*time.Second) {
		t.Fatal("connection through the old server not cut within 3 s")
	}
	beforeB := relayB.down.Load()
	if n, err := fetchVia(conn(), testURL, 10*time.Second); err != nil || n != int64(len(payload)) || relayB.down.Load()-beforeB < int64(len(payload)) {
		t.Fatalf("traffic via B after switch: %d %v", n, err)
	}

	// 2. A route change (site rules): in place, nothing replaced but the rules. A live flow
	// through B whose target becomes "block" is closed; a new connection to it does not
	// reach the server; other targets still go through B.
	nB := relayB.conns.Load()
	viaB2, err := socksDial(conn(), "203.0.113.82:80")
	if err != nil {
		t.Fatal(err)
	}
	defer viaB2.Close()
	viaB2.Write([]byte("GET /blob HTTP/1.1\r\nHost: 203.0.113.82\r\n"))
	waitFor(t, "flow to .82 through B", 5*time.Second, func() bool { return relayB.conns.Load() >= nB+1 })
	st = a.GetSettings()
	st.SiteRules = []model.SiteRule{{Value: "example.org", Action: "direct"}, {Value: "203.0.113.82", Action: "block"}}
	logMu.Lock()
	seen := len(logs)
	logMu.Unlock()
	t0 = time.Now()
	if err := a.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "route change applied", 20*time.Second, func() bool {
		logMu.Lock()
		defer logMu.Unlock()
		for _, l := range logs[seen:] {
			if strings.Contains(l, "снова подключено") && strings.Contains(l, "на месте") && strings.Contains(l, "Переключаю") {
				return a.GetStatus().State == model.StateOn
			}
		}
		return false
	})
	t.Logf("luch-core: route change applied in %s", time.Since(t0).Round(time.Millisecond))
	if core.PID(inst()) != pid {
		t.Fatal("route change started a new core process")
	}
	if err := echoRound(direct, "after route change"); err != nil {
		t.Fatalf("direct connection cut by a route change: %v", err)
	}
	if !closedSoon(viaB2, 3*time.Second) {
		t.Fatal("live flow whose rule became «block» not closed within 3 s")
	}
	nB = relayB.conns.Load()
	if c, err := socksDial(conn(), "203.0.113.82:80"); err == nil {
		c.Write([]byte("GET /blob HTTP/1.1\r\nHost: 203.0.113.82\r\n\r\n"))
		time.Sleep(700 * time.Millisecond)
		c.Close()
	}
	if got := relayB.conns.Load(); got != nB {
		t.Fatalf("new connection to a blocked target reached the server (%d -> %d)", nB, got)
	}
	if n, err := fetchVia(conn(), testURL, 10*time.Second); err != nil || n != int64(len(payload)) || relayB.conns.Load() == nB {
		t.Fatalf("other traffic not through B after the route change: %d %v", n, err)
	}

	// 3. Back to xray.exe: a new process (and the old way of switching), then luch again.
	st = a.GetSettings()
	st.Engine = "xray"
	if err := a.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "on with xray.exe", 30*time.Second, func() bool {
		c := conn()
		if c == nil || a.GetStatus().State != model.StateOn {
			return false
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		_, hot := c.inst.(core.Applier)
		return c.inst != nil && !hot
	})
	t0 = time.Now()
	if err := a.Connect(idA); err != nil {
		t.Fatal(err)
	}
	onVia(idA)
	t.Logf("xray.exe: switched B -> A in %s", time.Since(t0).Round(time.Millisecond))
	if n, err := fetchVia(conn(), testURL, 10*time.Second); err != nil || n != int64(len(payload)) {
		t.Fatalf("traffic with xray.exe: %d %v", n, err)
	}
	st = a.GetSettings()
	st.Engine = "luch"
	if err := a.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "on with luch-core again", 30*time.Second, func() bool {
		c := conn()
		if c == nil || a.GetStatus().State != model.StateOn {
			return false
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		_, hot := c.inst.(core.Applier)
		return hot
	})
	last := inst()

	// 4. Disconnect stops luch-core.
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-last.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("luch-core still running after Disconnect")
	}
	if a.GetStatus().State != model.StateOff {
		t.Fatalf("after disconnect: %+v", a.GetStatus())
	}
}
