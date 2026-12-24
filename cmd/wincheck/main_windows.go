//go:build windows

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"luch/internal/app"
	"luch/internal/model"
)

var (
	step     = flag.String("step", "", "schtasks|proxy|tun-xray|tun-singbox|window|cleanup|marker")
	coreDir  = flag.String("core", "", "folder with xray.exe, wintun.dll, sing-box.exe used by the client")
	srvCore  = flag.String("server-core", "", "folder with xray.exe and sing-box.exe for the test servers (a copy)")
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
	if *step == "marker" {
		os.Exit(markerStep())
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
	mu       sync.Mutex
	statuses []model.Status
}

func newHarness(mode string, killSwitch bool) *harness {
	h := &harness{}
	dir, err := os.MkdirTemp("", "luch-check-*")
	if err != nil {
		panic(err)
	}
	h.dataDir = dir
	if err := prepareGeo(dir); err != nil {
		logf("geo databases not prepared (%v): connecting without them", err)
	}
	a, err := app.New(app.Options{
		DataDir: dir, CoreDir: *coreDir, Deps: app.RealDeps(),
		Emit: func(ev string, data any) {
			switch v := data.(type) {
			case model.Status:
				h.mu.Lock()
				h.statuses = append(h.statuses, v)
				h.mu.Unlock()
			case string:
				if ev == app.EventLog {
					logf("  engine: %s", v)
				}
			}
		},
		NetworkID: func() string { return "wincheck" },
	})
	if err != nil {
		panic(err)
	}
	if err := app.Startup(a); err != nil {
		logf("startup: %v", err)
	}
	h.app = a
	atCleanup(func() {
		app.Shutdown(a)
		os.RemoveAll(dir)
	})
	s := a.GetSettings()
	s.Mode = mode
	s.KillSwitch = killSwitch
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
