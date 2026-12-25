//go:build windows

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"luch/internal/app"
	"luch/internal/model"
	"luch/internal/prober"
)

var (
	step     = flag.String("step", "", "schtasks|proxy|tun-xray|tun-singbox|hysteria|dnsname|tunbusy|dnsreauth|tunreauth|fwapp|tunmtu|udpcone|kspaths|corecmp|soak|window|cleanup|marker")
	coreDir  = flag.String("core", "", "folder with xray.exe, wintun.dll, sing-box.exe used by the client")
	outDir   = flag.String("out", "wincheck-out", "logs and results")
	exePath  = flag.String("exe", "", "Luch.exe (window step)")
	deadline = flag.Duration("deadline", 4*time.Minute, "hard limit for this step")
	marker   = flag.String("marker", "", "marker step: file to write")
)

type result struct {
	Step   string `json:"step"`
	Check  string `json:"check"`
	Status string `json:"status"` // pass|fail|skip
	Detail string `json:"detail"`
}

var (
	resMu   sync.Mutex
	results []result
	logger  *log.Logger
	cleanup []func()
	cleanMu sync.Mutex
)

func pass(check, detail string, a ...any) { record(check, "pass", fmt.Sprintf(detail, a...)) }
func fail(check, detail string, a ...any) { record(check, "fail", fmt.Sprintf(detail, a...)) }
func skip(check, detail string, a ...any) { record(check, "skip", fmt.Sprintf(detail, a...)) }
func expect(ok bool, check, detail string, a ...any) bool {
	if ok {
		pass(check, detail, a...)
	} else {
		fail(check, detail, a...)
	}
	return ok
}

func record(check, status, detail string) {
	r := result{Step: *step, Check: check, Status: status, Detail: detail}
	resMu.Lock()
	results = append(results, r)
	resMu.Unlock()
	logger.Printf("[%s] %s: %s", strings.ToUpper(status), check, detail)
	f, err := os.OpenFile(filepath.Join(*outDir, "results.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err == nil {
		b, _ := json.Marshal(r)
		f.Write(append(b, '\n'))
		f.Close()
	}
}

func logf(format string, a ...any) { logger.Printf(format, a...) }

func atCleanup(f func()) {
	cleanMu.Lock()
	cleanup = append(cleanup, f)
	cleanMu.Unlock()
}

func runCleanup() {
	cleanMu.Lock()
	fs := cleanup
	cleanup = nil
	cleanMu.Unlock()
	for i := len(fs) - 1; i >= 0; i-- {
		func() {
			defer func() { recover() }()
			fs[i]()
		}()
	}
}

func main() {
	flag.Parse()
	if *engineFlag != "xray" && *engineFlag != "luch" {
		fmt.Fprintln(os.Stderr, "-engine must be xray or luch")
		os.Exit(2)
	}
	if *step == "marker" {
		os.Exit(markerStep())
	}
	// Absolute: cores resolve relative paths (certificates) against their own folder.
	if abs, err := filepath.Abs(*outDir); err == nil {
		*outDir = abs
	}
	_ = os.MkdirAll(*outDir, 0o755)
	lf, err := os.OpenFile(filepath.Join(*outDir, *step+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		panic(err)
	}
	logger = log.New(io.MultiWriter(os.Stdout, lf), "", log.Ltime|log.Lmicroseconds)
	logf("wincheck step %s, deadline %s, admin %v", *step, *deadline, isAdmin())
	timer := time.AfterFunc(*deadline, func() {
		fail("deadline", "step did not finish within %s; cleaning up", *deadline)
		runCleanup()
		os.Exit(3)
	})
	defer timer.Stop()
	func() {
		defer func() {
			if r := recover(); r != nil {
				fail("panic", "%v", r)
			}
		}()
		switch *step {
		case "schtasks":
			schtasksStep()
		case "proxy":
			proxyStep()
		case "tun-xray":
			tunStep(false)
		case "tun-singbox":
			tunStep(true)
		case "window":
			windowStep()
		case "cleanup":
			cleanupStep()
		case "bench":
			benchStep()
		case "corecmp":
			corecmpStep()
		case "kspaths":
			ksPathsStep()
		case "soak":
			soakStep()
		case "hysteria":
			hysteriaStep()
		case "dnsname":
			dnsNameStep()
		case "tunbusy":
			tunBusyStep()
		case "dnsreauth":
			dnsReauthStep()
		case "tunreauth":
			tunReauthStep()
		case "fwapp":
			fwAppStep()
		case "tunmtu":
			tunMTUStep()
		case "udpcone":
			udpConeStep()
		default:
			fail("args", "unknown step %q", *step)
		}
	}()
	runCleanup()
	failed := 0
	for _, r := range results {
		if r.Status == "fail" {
			failed++
		}
	}
	logf("step %s done: %d checks, %d failed", *step, len(results), failed)
	if failed > 0 {
		os.Exit(1)
	}
}

// ---- engine harness ----

type harness struct {
	app      *app.App
	dataDir  string
	mode     string
	mu       sync.Mutex
	statuses []model.Status
	// ons: one entry per move of the status to "on". In TUN mode each is probed at that
	// very moment, inside the status event: the adapter must exist and a fresh connection
	// must already leave from the TUN address ("connected" not before traffic goes
	// through the adapter).
	ons []onProbe
	// logHook, when set, sees every engine log line (bench: timings from the log).
	logHook func(t time.Time, line string)
	// statusHook snapshots safety counters at the actual status event, before
	// waitOn polling can include packets from a later, stable proxy interval.
	statusHook func(model.Status)
	// close shuts the engine down and removes its data folder (also run at cleanup).
	close func()
}

// keepServerNames: the next harness lets the core resolve server names (as 0.3.2), for the
// "before" half of the dnsname step.
var keepServerNames bool

// buildHook, when set, rewrites every core config the engine builds (bench variants).
var buildHook func(cfg []byte) []byte

// The local ports of the last config built: the bench talks to the proxy directly.
var lastSocksPort, lastHTTPPort atomic.Int64

type onProbe struct {
	at      time.Time
	adapter bool
	local   string
	err     error
	proxy   bool
}

// probeOn is called inside the engine's status event, before the engine goes on.
func probeOn() onProbe {
	p := onProbe{at: time.Now(), adapter: adapterExists(tunName)}
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.Dial("tcp4", "1.1.1.1:443")
	if err != nil {
		p.err = err
		return p
	}
	p.local = c.LocalAddr().String()
	c.Close()
	return p
}

// onCount is the number of moves to "on" so far.
func (h *harness) onCount() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.ons) }

// waitOn waits for a move to "on" after the first prev ones and returns its probe.
func (h *harness) waitOn(prev int, d time.Duration) (onProbe, bool) {
	ok := waitFor(d, func() bool { return h.onCount() > prev && h.app.GetStatus().State == model.StateOn })
	h.mu.Lock()
	defer h.mu.Unlock()
	if !ok || len(h.ons) <= prev {
		return onProbe{}, false
	}
	return h.ons[len(h.ons)-1], true
}

// checkOnOrder: every "connected" so far came with the adapter up and traffic in it.
func (h *harness) checkOnOrder(when string) {
	h.mu.Lock()
	ons := append([]onProbe(nil), h.ons...)
	h.mu.Unlock()
	bad := []string{}
	for i, p := range ons {
		if p.proxy {
			continue
		}
		if !p.adapter || p.err != nil || !inTunNet(p.local) {
			bad = append(bad, fmt.Sprintf("#%d at %s: adapter %v, local %q, %v", i+1, p.at.Format("15:04:05.000"), p.adapter, p.local, p.err))
		}
	}
	expect(len(ons) > 0 && len(bad) == 0, "connected only with traffic through the adapter "+when, "%d times connected; wrong: %s", len(ons), strings.Join(bad, "; "))
}

func newHarness(mode string, killSwitch bool) *harness {
	h := &harness{mode: mode}
	dir, err := os.MkdirTemp("", "luch-check-*")
	if err != nil {
		panic(err)
	}
	h.dataDir = dir
	if err := prepareGeo(dir); err != nil {
		logf("geo databases not prepared (%v): connecting without them", err)
	}
	deps := app.RealDeps()
	build := deps.Build
	deps.Build = func(in app.BuildInput) ([]byte, error) {
		lastSocksPort.Store(int64(in.SocksPort))
		lastHTTPPort.Store(int64(in.HTTPPort))
		cfg, err := build(in)
		if err == nil && buildHook != nil {
			cfg = buildHook(cfg)
		}
		return cfg, err
	}
	var probe prober.Options
	if *step == "kspaths" {
		// Automatic selection must use the same local fixture, not a remote
		// download service whose reachability would confound guard tests.
		probe = prober.Options{URL: "http://" + reauthTarget + "/dl",
			Timeout: 8 * time.Second, SlowKbps: 1, SlowFirstByteMs: 30000}
	}
	a, err := app.New(app.Options{
		DataDir: dir, CoreDir: *coreDir, Deps: deps,
		Probe: probe,
		Emit: func(ev string, data any) {
			switch v := data.(type) {
			case model.Status:
				h.mu.Lock()
				prev := ""
				if n := len(h.statuses); n > 0 {
					prev = h.statuses[n-1].State
				}
				h.statuses = append(h.statuses, v)
				mode, hook := h.mode, h.statusHook
				h.mu.Unlock()
				if hook != nil && prev != v.State {
					hook(v)
				}
				if v.State == model.StateOn && prev != model.StateOn {
					p := onProbe{at: time.Now(), proxy: mode != "tun"}
					if mode == "tun" {
						p = probeOn()
						logf("status on: adapter %v, new connection from %q %v", p.adapter, p.local, p.err)
					}
					h.mu.Lock()
					h.ons = append(h.ons, p)
					h.mu.Unlock()
				}
			case string:
				if ev == app.EventLog {
					logf("  engine: %s", v)
					h.mu.Lock()
					hook := h.logHook
					h.mu.Unlock()
					if hook != nil {
						hook(time.Now(), v)
					}
				}
			}
		},
		NetworkID:       func() string { return "wincheck" },
		KeepServerNames: keepServerNames,
	})
	if err != nil {
		panic(err)
	}
	if err := app.Startup(a); err != nil {
		logf("startup: %v", err)
	}
	h.app = a
	var once sync.Once
	h.close = func() {
		once.Do(func() {
			app.Shutdown(a)
			os.RemoveAll(dir)
		})
	}
	atCleanup(h.close)
	s := a.GetSettings()
	s.Mode = mode
	s.KillSwitch = killSwitch
	// JSON keeps the historical base/head bench buildable against pre-Engine
	// model.Settings too. On current sources this is Settings.Engine.
	b, _ := json.Marshal(s)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(b, &fields)
	fields["engine"], _ = json.Marshal(*engineFlag)
	b, _ = json.Marshal(fields)
	_ = json.Unmarshal(b, &s)
	if err := a.SaveSettings(s); err != nil {
		panic(err)
	}
	return h
}

func (h *harness) setKillSwitch(on bool) {
	s := h.app.GetSettings()
	s.KillSwitch = on
	_ = h.app.SaveSettings(s)
}

func (h *harness) waitStatus(d time.Duration, ok func(model.Status) bool) (model.Status, bool) {
	end := time.Now().Add(d)
	for {
		s := h.app.GetStatus()
		if ok(s) {
			return s, true
		}
		if time.Now().After(end) {
			return s, false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (h *harness) importLink(link string) (model.Server, error) {
	ss, err := h.app.ImportText(link)
	if err != nil && len(ss) == 0 {
		return model.Server{}, err
	}
	if len(ss) == 0 {
		return model.Server{}, fmt.Errorf("no server from link")
	}
	return ss[0], nil
}

func cmdOut(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(b)), err
}

func ps(script string) (string, error) {
	return cmdOut("powershell", "-NoProfile", "-NonInteractive", "-Command", "$ProgressPreference='SilentlyContinue'; "+script)
}
