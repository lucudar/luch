package app

import (
	"bytes"
	"context"
	"fmt"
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

// On luch-core, another network starts a new generation of connections (old flows end,
// new ones work) without a new process; the diagnostics carry the core's counters.
func TestLuchCoreRenewOnNetworkChange(t *testing.T) {
	bin, lbin := os.Getenv("XRAY_BIN"), os.Getenv("LUCH_CORE_BIN")
	if bin == "" || lbin == "" {
		t.Skip("XRAY_BIN and LUCH_CORE_BIN not set")
	}
	bin, _ = filepath.Abs(bin)
	lbin, _ = filepath.Abs(lbin)
	dir := t.TempDir()
	payload := bytes.Repeat([]byte("n"), 32768)
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	defer blob.Close()
	const testURL = "http://203.0.113.82/blob"
	port := freePortT(t)
	startServerCore(t, bin, map[string]any{"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"decryption": "none", "users": []any{map[string]any{"id": testUUID}}}}},
		"outbounds": []any{freedomTo(blob.Listener.Addr().String())}}, "server")
	waitPort(t, port)
	var netID atomic.Value
	netID.Store("net-one")
	var logMu sync.Mutex
	var logs []string
	deps := RealDeps()
	deps.GeoURLs = func(model.RoutingProfile) (GeoURLs, error) { return GeoURLs{}, fmt.Errorf("test: geo off") }
	a, err := New(Options{
		DataDir: filepath.Join(dir, "data"), CoreDir: filepath.Dir(bin), Deps: deps,
		Luch: &core.Luch{Dir: filepath.Dir(lbin)}, SysProxy: &fakeSys{},
		Probe:   prober.Options{URL: testURL, Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000},
		Monitor: time.Hour, MonitorActive: time.Hour,
		Emit: func(ev string, data any) {
			if l, ok := data.(string); ok && ev == EventLog {
				logMu.Lock()
				logs = append(logs, l)
				logMu.Unlock()
			}
		},
		NetworkID:    func() string { return netID.Load().(string) },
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
	ss, err := a.ImportText("vless://" + testUUID + "@127.0.0.1:" + strconv.Itoa(port) + "?type=tcp&security=none#S")
	if err != nil || len(ss) != 1 {
		t.Fatal(err)
	}
	st := a.GetSettings()
	st.Mode, st.Engine = "proxy", "luch"
	if err := a.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	if err := a.Connect(ss[0].ID); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	old, err := socksDial(c, "203.0.113.82:80")
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	old.Write([]byte("GET /blob HTTP/1.1\r\nHost: 203.0.113.82\r\n"))
	time.Sleep(300 * time.Millisecond)
	netID.Store("net-two")
	waitFor(t, "new generation after the network changed", 15*time.Second, func() bool {
		logMu.Lock()
		defer logMu.Unlock()
		for _, l := range logs {
			if strings.Contains(l, "сеть сменилась: новое поколение соединений") {
				return true
			}
		}
		return false
	})
	if !closedSoon(old, 3*time.Second) {
		t.Fatal("a flow of the old network still open")
	}
	c.mu.Lock()
	same := c.inst == inst
	c.mu.Unlock()
	if !same || a.GetStatus().State != model.StateOn {
		t.Fatalf("network change restarted the core or left the status: same=%v %+v", same, a.GetStatus())
	}
	if n, err := fetchVia(c, testURL, 10*time.Second); err != nil || n != int64(len(payload)) {
		t.Fatalf("traffic after the new generation: %d %v", n, err)
	}
	path, err := a.ExportDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	diag, _ := os.ReadFile(path)
	if !bytes.Contains(diag, []byte("Счётчики luch-core: неудачные соединения по стадиям")) || !bytes.Contains(diag, []byte("обновлений соединений 1")) {
		t.Fatalf("diagnostics without the core's counters:\n%s", diag[:min(len(diag), 1500)])
	}
}
