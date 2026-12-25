package app

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
)

func TestReportTimelineAndBreaks(t *testing.T) {
	var h reportHistory
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	off := model.Status{State: model.StateOff}
	connecting := model.Status{State: model.StateConnecting, Step: StepSub}
	h.status(at, off, connecting, "srv-fixture", false)
	h.stage(at, StepSub, "Обновляем список")
	coreStage := connecting
	coreStage.Step = StepCore
	h.status(at.Add(20*time.Millisecond), connecting, coreStage, "srv-fixture", false)
	h.stage(at.Add(20*time.Millisecond), StepCore, "Запускаем ядро")
	on := model.Status{State: model.StateOn}
	h.status(at.Add(80*time.Millisecond), coreStage, on, "srv-fixture", false)
	switching := model.Status{State: model.StateSwitching, Step: StepCore, Error: "Ядро остановилось"}
	h.status(at.Add(time.Second), on, switching, "srv-fixture", false)
	h.log("ядро упало: fixture")
	h.log("переключился с fixture на fixture")
	h.log("сервер fixture: frozen — fixture")
	h.status(at.Add(1200*time.Millisecond), switching, on, "srv-next", false)
	h.status(at.Add(2*time.Second), on, off, "srv-next", true)
	if len(h.attempts) != 2 || h.attempts[0].TotalMS != 80 || h.attempts[0].Stages[1].MS != 20 || h.attempts[0].Outcome != "on" {
		t.Fatalf("%+v", h.attempts)
	}
	if len(h.breaks) != 1 || h.breaks[0].RecoveryMS != 200 || h.crashes != 1 || h.switches != 1 || h.freezes != 1 {
		t.Fatalf("breaks=%+v counters=%d/%d/%d", h.breaks, h.crashes, h.switches, h.freezes)
	}
	h.status(at.Add(3*time.Second), off, connecting, "", false)
	h.status(at.Add(4*time.Second), connecting, off, "", true)
	if h.attempts[2].Outcome != "cancelled" {
		t.Fatal(h.attempts)
	}
	h.status(at.Add(5*time.Second), off, connecting, "", false)
	failed := model.Status{State: model.StateError, Error: "fixture failure"}
	h.status(at.Add(6*time.Second), connecting, failed, "", false)
	if h.attempts[3].Outcome != "error" || h.attempts[3].Error != "fixture failure" {
		t.Fatal(h.attempts)
	}
	for i := 0; i < 60; i++ {
		h.status(at, off, connecting, "", false)
		h.status(at, connecting, on, "", false)
		h.status(at, on, switching, "", false)
		h.status(at, switching, off, "", false)
	}
	if len(h.attempts) != 50 || len(h.breaks) != 50 {
		t.Fatal("unbounded history")
	}
}

func TestReportRedactionSelfCheck(t *testing.T) {
	r := NewRedactor([]byte("fixture-key-not-a-real-secret"))
	r.SetKnown([]model.Server{{ID: "fixture", Address: "vpn.report.example"}, {Address: "203.0.113.77"}, {Address: "10.7.8.9"}}, []model.Subscription{{URL: "https://subscription.report.example/fixture-token"}}, nil)
	secrets := []string{
		"vless://4d7e7db1-6171-4fba-b6e8-bbdb71234567@vpn.report.example:443",
		"4d7e7db1-6171-4fba-b6e8-bbdb71234567", "vpn.report.example", "203.0.113.77", "10.7.8.9",
		"https://subscription.report.example/fixture-token",
	}
	raw := strings.Join(secrets, "\n") + `\npassword="fixture-password"`
	clean, err := r.safeReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append(secrets, "fixture-password") {
		if strings.Contains(clean, s) {
			t.Fatalf("leak %q in %s", s, clean)
		}
	}
	if !strings.Contains(clean, "srv-") {
		t.Fatal(clean)
	}
	for _, s := range secrets {
		if r.checkReport(s) == nil {
			t.Fatalf("self-check accepted %q", s)
		}
	}
	if r.checkReport(clean) != nil {
		t.Fatal("safe report rejected")
	}
	if s, err := r.safeReport("fixture-lan-host", "fixture-lan-host"); err != nil || strings.Contains(s, "fixture-lan-host") {
		t.Fatalf("single-label host: %s %v", s, err)
	}
	if label := r.reportServerLabel("203.0.113.77"); !strings.HasPrefix(label, "srv-") {
		t.Fatal(label)
	}
}

type reportFixtureCore struct{}

func (reportFixtureCore) Name() string                            { return "fixture" }
func (reportFixtureCore) Version(context.Context) (string, error) { return "fixture-1.0", nil }
func (reportFixtureCore) Test(context.Context, []byte) error      { return nil }
func (reportFixtureCore) Runner() core.Runner                     { return nil }

func newReportFixture(t *testing.T) *App {
	t.Helper()
	a, err := New(Options{DataDir: t.TempDir(), Core: reportFixtureCore{}, SingBox: reportFixtureCore{}, NetworkID: func() string { return "fixture" }})
	if err != nil {
		t.Fatal(err)
	}
	a.st.Settings.Engine = "luch"
	a.st.Settings.Mode = "proxy"
	a.status.State = model.StateOff
	return a
}

func reportHTTPFixture(t *testing.T) (*httptest.Server, []reportTarget) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		if r.URL.Path == "/down" {
			_, _ = w.Write(make([]byte, 128<<10))
		} else {
			_, _ = io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	return s, []reportTarget{{"local fixture", s.URL + "/down", s.URL + "/latency", u.Host}}
}

// Minimal authenticated SOCKS5 fixture, deliberately independent of the client library.
func reportSOCKSFixture(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				h := make([]byte, 2)
				if _, e := io.ReadFull(c, h); e != nil {
					return
				}
				methods := make([]byte, int(h[1]))
				if _, e := io.ReadFull(c, methods); e != nil {
					return
				}
				_, _ = c.Write([]byte{5, 2})
				if _, e := io.ReadFull(c, h); e != nil {
					return
				}
				user := make([]byte, int(h[1]))
				if _, e := io.ReadFull(c, user); e != nil {
					return
				}
				p := make([]byte, 1)
				if _, e := io.ReadFull(c, p); e != nil {
					return
				}
				pass := make([]byte, int(p[0]))
				if _, e := io.ReadFull(c, pass); e != nil {
					return
				}
				if string(user) != "fixture-user" || string(pass) != "fixture-pass" {
					_, _ = c.Write([]byte{1, 1})
					return
				}
				_, _ = c.Write([]byte{1, 0})
				req := make([]byte, 4)
				if _, e := io.ReadFull(c, req); e != nil {
					return
				}
				var host string
				switch req[3] {
				case 1:
					ip := make([]byte, 4)
					if _, e := io.ReadFull(c, ip); e != nil {
						return
					}
					host = net.IP(ip).String()
				case 3:
					if _, e := io.ReadFull(c, p); e != nil {
						return
					}
					name := make([]byte, int(p[0]))
					if _, e := io.ReadFull(c, name); e != nil {
						return
					}
					host = string(name)
				default:
					return
				}
				if _, e := io.ReadFull(c, h); e != nil {
					return
				}
				port := int(binary.BigEndian.Uint16(h))
				// This fixture only ever forwards to our local httptest listener.
				ip := net.ParseIP(host)
				if ip == nil || !ip.IsLoopback() {
					return
				}
				up, e := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), time.Second)
				if e != nil {
					return
				}
				defer up.Close()
				_ = up.SetDeadline(time.Now().Add(5 * time.Second))
				count.Add(1)
				_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				copied := make(chan struct{})
				go func() { _, _ = io.Copy(up, c); _ = up.Close(); close(copied) }()
				_, _ = io.Copy(c, up)
				_ = c.Close()
				<-copied
			}()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); wg.Wait() })
	return l.Addr().(*net.TCPAddr).Port, &count
}

func TestReportSpeedDirectAndSOCKS(t *testing.T) {
	_, targets := reportHTTPFixture(t)
	port, count := reportSOCKSFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := reportSpeeds(ctx, reportConnection{port: port, user: "fixture-user", pass: "fixture-pass", mode: "proxy"}, model.Status{State: model.StateOn}, targets)
	if strings.Count(out, "(5/5)") != 4 || strings.Count(out, "131072 bytes") != 2 || count.Load() < 11 {
		t.Fatalf("SOCKS connects=%d\n%s", count.Load(), out)
	}
	for _, secret := range []string{"fixture-pass", "fixture-user"} {
		if strings.Contains(out, secret) {
			t.Fatal("credential leak")
		}
	}
	d, err := reportSOCKSDial(reportConnection{port: port, user: "bad", pass: "bad"})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := d(ctx, "tcp", targets[0].TCP); err == nil {
		c.Close()
		t.Fatal("wrong authentication accepted")
	}
}

func TestReportSpeedLimitAndHTTPFailure(t *testing.T) {
	var bytes atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			w.WriteHeader(503)
			return
		}
		chunk := make([]byte, 64<<10)
		for i := 0; i < 600; i++ {
			n, err := w.Write(chunk)
			bytes.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL)
	d, _ := reportDirectDial("")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := measureReportPath(ctx, "fixture", d, []reportTarget{{"local", s.URL + "/down", s.URL + "/bad", u.Host}})
	if !strings.Contains(out, "25000000 bytes") || !strings.Contains(out, "HTTP 503") {
		t.Fatal(out)
	}
}

func TestReportOverallTimeCap(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer s.Close()
	u, _ := url.Parse(s.URL)
	a := newReportFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	path, err := a.exportReport(ctx, []reportTarget{{"stall fixture", s.URL, s.URL, u.Host}}, []string{t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("report ignored context: %v", time.Since(start))
	}
	if a.GetReportProgress().Busy {
		t.Fatal("busy flag stuck")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "лимит") && !strings.Contains(string(raw), "Лимит") {
		t.Fatal(string(raw))
	}
}

func TestReportExampleAndSaveFallback(t *testing.T) {
	_, targets := reportHTTPFixture(t)
	a := newReportFixture(t)
	port, _ := reportSOCKSFixture(t)
	a.conn = &connection{ctx: context.Background(), socksPort: port, user: "fixture-user", pass: "fixture-pass", mode: "proxy", server: model.Server{ID: "fixture", Address: "vpn.report.example"}}
	a.st.Servers = []model.Server{a.conn.server}
	a.status = model.Status{State: model.StateOn, ServerID: "fixture"}
	at := time.Now().Add(-2 * time.Second)
	connecting := model.Status{State: model.StateConnecting, Step: StepCore}
	on := model.Status{State: model.StateOn}
	a.reportHistory.status(at, model.Status{}, connecting, "srv-fixture", false)
	a.reportHistory.stage(at, StepCore, "Запускаем ядро")
	a.reportHistory.status(at.Add(100*time.Millisecond), connecting, on, "srv-fixture", false)
	a.reportHistory.status(at.Add(time.Second), on, model.Status{State: model.StateSwitching, Error: "Ядро остановилось"}, "srv-fixture", false)
	a.reportHistory.status(at.Add(1300*time.Millisecond), model.Status{State: model.StateSwitching}, on, "srv-fixture", false)
	a.logf("app", "ядро упало: fixture")
	a.logf("app", "vless://4d7e7db1-6171-4fba-b6e8-bbdb71234567@vpn.report.example:443")
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path, err := a.exportReport(ctx, targets, []string{filepath.Join(dir, "absent-desktop"), dir})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filepath.Base(path), "Luch-otchet-") || filepath.Dir(path) != dir {
		t.Fatal(path)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "Движок: luch") || !strings.Contains(string(raw), "fixture-1.0") || strings.Contains(string(raw), "vpn.report.example") {
		t.Fatal(string(raw))
	}
	second, err := saveReport("fixture", []string{dir}, time.Now())
	if err != nil || second == path {
		t.Fatalf("collision: %s %v", second, err)
	}
	if a.RevealFile(filepath.Join(dir, "other")) == nil {
		t.Fatal("arbitrary reveal path accepted")
	}
	if out := os.Getenv("REPORT_EXAMPLE"); out != "" {
		if err := os.WriteFile(out, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("generated report: %s (%d bytes)", filepath.Base(path), len(raw))
}

func TestReportRefusesSaveOnLeak(t *testing.T) {
	_, targets := reportHTTPFixture(t)
	a := newReportFixture(t)
	a.st.Servers = []model.Server{{Address: "vpn.report.example"}}
	// A known host embedded in another hostname is not rewritten by the ordinary
	// token redactor. The final independent self-check must refuse to save it.
	a.logf("app", "prefixvpn.report.example")
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := a.exportReport(ctx, targets, []string{dir}); err == nil {
		t.Fatal("unsafe report saved")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatalf("files=%v error=%v", files, err)
	}
}

func TestReportTimelineCancelledReplacementAndRetry(t *testing.T) {
	a := newReportFixture(t)
	a.step(model.StateConnecting, StepSub, "fixture")
	a.logf("app", "отменяю идущее подключение")
	a.step(model.StateConnecting, StepSub, "fixture")
	a.setStatus(func(s *model.Status) { s.State = model.StateOn })
	if len(a.reportHistory.attempts) != 2 || a.reportHistory.attempts[0].Outcome != "cancelled" {
		t.Fatal(a.reportHistory.attempts)
	}
	a.step(model.StateSwitching, StepCore, "fixture")
	a.logf("app", "перезапуск не удался: fixture")
	a.step(model.StateSwitching, StepCore, "fixture")
	a.setStatus(func(s *model.Status) { s.State = model.StateOn })
	if len(a.reportHistory.attempts) != 4 || a.reportHistory.attempts[2].Outcome != "error" || a.reportHistory.attempts[3].Outcome != "on" {
		t.Fatal(a.reportHistory.attempts)
	}
}

func TestReportNoVPNAndKillSwitch(t *testing.T) {
	_, targets := reportHTTPFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out := reportSpeeds(ctx, reportConnection{}, model.Status{State: model.StateOff}, targets)
	if !strings.Contains(out, "VPN не подключён") || strings.Contains(out, "0/5") {
		t.Fatal(out)
	}
	out = reportSpeeds(ctx, reportConnection{mode: "tun", iface: "fixture"}, model.Status{State: model.StateError, NetBlocked: true}, targets)
	if !strings.Contains(out, "kill switch держит сеть закрытой") {
		t.Fatal(out)
	}
	out = reportSpeeds(ctx, reportConnection{mode: "tun"}, model.Status{}, targets)
	if !strings.Contains(out, "физический интерфейс неизвестен") {
		t.Fatal(out)
	}
}

func TestReportConcurrentStatusAndRecording(t *testing.T) {
	a := newReportFixture(t)
	a.st.Servers = []model.Server{{ID: "fixture", Address: "vpn.report.example"}}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 30; n++ {
				a.step(model.StateConnecting, StepCore, "fixture")
				a.setStatus(func(s *model.Status) { s.State = model.StateOn; s.ServerID = "fixture" })
				a.logf("app", "fixture %d", n)
				_ = a.reportHistory.text(time.Now())
				_ = a.GetReportProgress()
			}
		}()
	}
	wg.Wait()
	if len(a.reportHistory.attempts) > 50 {
		t.Fatal(fmt.Sprint(len(a.reportHistory.attempts)))
	}
}
