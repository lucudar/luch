package app

import (
	"context"
	"errors"
	"fmt"
	"luch/internal/core"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"luch/internal/brand"
	"luch/internal/model"
)

type reportStage struct {
	Code, Text string
	MS         int64
}
type reportAttempt struct {
	Start                  time.Time
	Server, Outcome, Error string
	TotalMS                int64
	Stages                 []reportStage
}
type reportBreak struct {
	Start      time.Time
	Reason     string
	RecoveryMS int64 // -1 until the connection is restored
}
type reportHistory struct {
	mu                         sync.Mutex
	attempts                   []reportAttempt
	breaks                     []reportBreak
	active                     bool
	crashes, switches, freezes int
}

// status is called under App.mu so transitions stay in their original order.
func (h *reportHistory) status(now time.Time, before, after model.Status, label string, stopping bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if before.State == model.StateOn && (after.State == model.StateSwitching || after.State == model.StateError) && !stopping {
		h.breaks = append(h.breaks, reportBreak{now, after.Error, -1})
		if len(h.breaks) > 50 {
			h.breaks = h.breaks[1:]
		}
	}
	if len(h.breaks) > 0 && after.Error != "" {
		b := &h.breaks[len(h.breaks)-1]
		if b.RecoveryMS < 0 {
			b.Reason = after.Error
		}
	}
	starting := after.State == model.StateConnecting || after.State == model.StateSwitching
	if !h.active && starting {
		h.attempts = append(h.attempts, reportAttempt{Start: now, Server: label})
		if len(h.attempts) > 50 {
			h.attempts = h.attempts[1:]
		}
		h.active = true
	}
	if h.active {
		a := &h.attempts[len(h.attempts)-1]
		if label != "" {
			a.Server = label
		}
		if after.Step != "" && (len(a.Stages) == 0 || a.Stages[len(a.Stages)-1].Code != after.Step) {
			a.Stages = append(a.Stages, reportStage{Code: after.Step, MS: now.Sub(a.Start).Milliseconds()})
			if len(a.Stages) > 200 {
				a.Stages = a.Stages[1:]
			}
		}
		if !starting {
			a.Outcome = map[string]string{model.StateOn: "on", model.StateError: "error"}[after.State]
			if a.Outcome == "" {
				a.Outcome = "cancelled"
			}
			a.Error, a.TotalMS = after.Error, now.Sub(a.Start).Milliseconds()
			h.active = false
		}
	}
	if after.State == model.StateOn && len(h.breaks) > 0 {
		b := &h.breaks[len(h.breaks)-1]
		if b.RecoveryMS < 0 {
			b.RecoveryMS = now.Sub(b.Start).Milliseconds()
		}
	}
}

func (h *reportHistory) stage(now time.Time, code, text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.active {
		return
	}
	a := &h.attempts[len(h.attempts)-1]
	if n := len(a.Stages); n > 0 && a.Stages[n-1].Code == code && a.Stages[n-1].Text == "" {
		a.Stages[n-1].Text = text
	} else {
		a.Stages = append(a.Stages, reportStage{code, text, now.Sub(a.Start).Milliseconds()})
		if len(a.Stages) > 200 {
			a.Stages = a.Stages[1:]
		}
	}
}

func (h *reportHistory) log(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	outcome := ""
	if strings.HasPrefix(text, "отменяю идущее подключение") {
		outcome = "cancelled"
	}
	for _, prefix := range []string{"перезапуск не удался:", "переподключение не удалось:", "переключение не удалось:"} {
		if strings.HasPrefix(text, prefix) {
			outcome = "error"
		}
	}
	if h.active && outcome != "" {
		a := &h.attempts[len(h.attempts)-1]
		a.Outcome, a.TotalMS = outcome, time.Since(a.Start).Milliseconds()
		if outcome == "error" {
			a.Error = text
		}
		h.active = false
	}
	if strings.HasPrefix(text, "ядро упало:") {
		h.crashes++
	}
	if strings.HasPrefix(text, "переключился с ") {
		h.switches++
	}
	if strings.Contains(text, ": frozen —") {
		h.freezes++
	}
}

func (h *reportHistory) text(now time.Time) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "\nПопытки подключения (последние 50, только этот запуск):\n")
	for _, a := range h.attempts {
		outcome, ms := a.Outcome, a.TotalMS
		if outcome == "" {
			outcome, ms = "in progress", now.Sub(a.Start).Milliseconds()
		}
		fmt.Fprintf(&b, "%s сервер=%s итог=%s всего=%d ms ошибка=%s\n", a.Start.Format(time.RFC3339Nano), a.Server, outcome, ms, a.Error)
		for _, s := range a.Stages {
			fmt.Fprintf(&b, "  +%d ms %-8s %s\n", s.MS, s.Code, s.Text)
		}
	}
	fmt.Fprintf(&b, "\nОбрывы (не кнопка «Отключить», последние 50):\n")
	for _, br := range h.breaks {
		recovery := fmt.Sprintf("%d ms", br.RecoveryMS)
		if br.RecoveryMS < 0 {
			recovery = fmt.Sprintf("не восстановлено, прошло %d ms", now.Sub(br.Start).Milliseconds())
		}
		fmt.Fprintf(&b, "%s причина=%s восстановление=%s\n", br.Start.Format(time.RFC3339Nano), br.Reason, recovery)
	}
	fmt.Fprintf(&b, "Счётчики за этот запуск, по явным событиям журнала: падений ядра=%d автопереключений=%d подтверждённых frozen=%d\n", h.crashes, h.switches, h.freezes)
	return b.String()
}

// reportStatusLocked does not acquire pendMu or c.mu: either can be held by a caller.
func (a *App) reportStatusLocked(before, after model.Status) {
	if before.State == after.State && before.Step == after.Step && before.ServerID == after.ServerID && before.Error == after.Error && after.State != model.StateConnecting && after.State != model.StateSwitching {
		return
	}
	label := ""
	id := after.ServerID
	if id == "" && after.State == model.StateConnecting {
		id = a.st.Settings.ServerID
	}
	for _, s := range a.st.Servers {
		if s.ID == id {
			label = a.redact.reportServerLabel(s.Address)
			break
		}
	}
	stopping := a.conn != nil && a.conn.ctx != nil && a.conn.ctx.Err() != nil
	a.reportHistory.status(time.Now(), before, after, label, stopping)
}

type ReportProgress struct {
	Busy bool   `json:"busy"`
	Text string `json:"text"`
}

func (a *App) GetReportProgress() ReportProgress {
	a.reportMu.Lock()
	defer a.reportMu.Unlock()
	return a.reportProgress
}
func (a *App) reportProgressText(s string) {
	a.reportMu.Lock()
	a.reportProgress.Text = s
	a.reportMu.Unlock()
}

type reportConnection struct {
	port                            int
	user, pass, mode, iface, server string
}

func (a *App) reportConnection() reportConnection {
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c == nil {
		return reportConnection{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return reportConnection{c.socksPort, c.user, c.pass, c.mode, c.bindIface, a.redact.reportServerLabel(c.server.Address)}
}

// ExportDiagnostics is the single report action; no real server is contacted directly.
func (a *App) ExportDiagnostics() (string, error) {
	ctx, cancel := context.WithTimeout(a.ctx(), 42*time.Second)
	defer cancel()
	return a.exportReport(ctx, defaultReportTargets(), reportFolders(a.store.Dir()))
}

func (a *App) exportReport(ctx context.Context, targets []reportTarget, folders []string) (string, error) {
	a.reportMu.Lock()
	if a.reportProgress.Busy {
		a.reportMu.Unlock()
		return "", errors.New("отчёт уже собирается")
	}
	a.reportProgress = ReportProgress{true, "Измеряем скорость и задержку…"}
	a.reportMu.Unlock()
	defer func() { a.reportMu.Lock(); a.reportProgress.Busy = false; a.reportMu.Unlock() }()
	c, st, settings := a.reportConnection(), a.GetStatus(), a.GetSettings()
	speed := make(chan string, 1)
	go func() {
		speedCtx, stop := context.WithTimeout(ctx, 32*time.Second)
		defer stop()
		speed <- reportSpeeds(speedCtx, c, st, targets)
	}()
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s — отчёт разработчику\n%s %s/%s\n", brand.Name, brand.Version, time.Now().Format(time.RFC3339), runtime.GOOS, runtime.GOARCH)
	engine := settings.Engine
	if engine == "" {
		engine = "xray"
	}
	fmt.Fprintf(&b, "Движок: %s; режим=%s kill switch=%v; статус=%s сеть закрыта=%v\nОшибка: %s\n", engine, settings.Mode, settings.KillSwitch, st.State, st.NetBlocked, st.Error)
	for _, v := range []struct {
		name    string
		version func(context.Context) (string, error)
	}{
		{"Основное ядро (" + engine + ")", a.opt.Core.Version}, {"sing-box", a.opt.SingBox.Version},
	} {
		vctx, done := context.WithTimeout(ctx, 2*time.Second)
		ver, err := v.version(vctx)
		done()
		fmt.Fprintf(&b, "%s: %s %v\n", v.name, ver, errOrEmpty(err))
	}
	if a.opt.Luch != nil && a.opt.Luch.Installed() {
		vctx, done := context.WithTimeout(ctx, 2*time.Second)
		ver, err := a.opt.Luch.Version(vctx)
		done()
		fmt.Fprintf(&b, "luch-core: %s %v\n", ver, errOrEmpty(err))
	}
	fmt.Fprintf(&b, "Текущий сервер: %s\n", c.server)
	a.mu.Lock()
	live := a.conn
	a.mu.Unlock()
	if live != nil {
		live.mu.Lock()
		running := "xray.exe"
		if _, hot := live.inst.(core.Applier); hot {
			running = "luch-core"
		} else if live.inst == nil {
			running = "нет (перезапуск)"
		}
		fmt.Fprintf(&b, "Работает: %s; переключений в сеансе=%d; sing-box=%v; фрагментация=%v\n", running, live.switchN, live.sb != nil, live.fragment)
		if live.mode == "tun" {
			fmt.Fprintf(&b, "Подсети TUN: %s\n", a.curTun())
		}
		live.mu.Unlock()
		if live.elev != nil {
			fmt.Fprintf(&b, "Kill switch (наши фильтры WFP): закрыто=%v\n", live.elev.Guard().Blocked())
		}
		if h := a.coreHealth(live); h != "" {
			fmt.Fprintf(&b, "Счётчики luch-core: %s\n", h)
		}
	}
	netID := a.opt.NetworkID()
	a.mu.Lock()
	fmt.Fprintf(&b, "Настройки: autoconnect=%v hwid=%v fingerprint=%s fragment=%s правил приложений=%d\nПодписок=%d серверов=%d профилей=%d\n",
		settings.AutoConnect, settings.SendHWID, settings.Fingerprint, settings.Fragment, len(settings.AppRules), len(a.st.Subscriptions), len(a.st.Servers), len(a.st.Profiles))
	var probes []string
	for _, srv := range a.st.Servers {
		p := a.st.Probes[netID][srv.ID]
		probes = append(probes, fmt.Sprintf("  %s %s %s: %s %s", a.redact.reportServerLabel(srv.Address), srv.Protocol, nameOr(srv.Core, "xray"), nameOr(p.State, "не проверен"), p.Reason))
	}
	a.mu.Unlock()
	sort.Strings(probes)
	b.WriteString("Пробы текущей сети:\n" + strings.Join(probes, "\n") + "\n")
	b.WriteString(a.reportDiversity(netID))
	b.WriteString(a.reportHistory.text(time.Now()))
	b.WriteString("\nСеть (публичные IP скрыты):\n")
	network := make(chan string, 1)
	go func() { network <- netDiag() }()
	select {
	case s := <-network:
		b.WriteString(s)
	case <-ctx.Done():
		b.WriteString("Общий лимит времени; диагностика сети прервана.\n")
	}
	select {
	case s := <-speed:
		b.WriteString(s)
	case <-ctx.Done():
		b.WriteString("\nЗамеры: общий лимит времени исчерпан.\n")
	}
	a.reportProgressText("Удаляем адреса и ключи, сохраняем файл…")
	end := a.GetStatus()
	endConn := a.reportConnection()
	fmt.Fprintf(&b, "\nСостояние после замеров: %s, сервер=%s\n", end.State, endConn.server)
	if st.State != end.State || c.server != endConn.server {
		b.WriteString("Внимание: соединение изменилось во время замеров; сравнение путей может быть неполным.\n")
	}
	b.WriteString("\nПоследние 1000 строк журнала:\n")
	b.WriteString(strings.Join(a.logs.last(1000), "\n"))
	a.mu.Lock()
	a.redact.SetKnown(a.st.Servers, a.st.Subscriptions, a.st.Profiles)
	var addresses []string
	for _, s := range a.st.Servers {
		addresses = append(addresses, s.Address)
	}
	a.mu.Unlock()
	text, err := a.redact.safeReport(b.String(), addresses...)
	if err != nil {
		return "", err
	}
	path, err := saveReport(text, folders, time.Now())
	if err == nil {
		a.reportMu.Lock()
		a.reportPath = path
		a.reportMu.Unlock()
		a.reportProgressText("Файл сохранён")
	}
	return path, err
}

var reportLink = regexp.MustCompile(`(?i)\b(?:https?|vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|wireguard|socks|happ|incy)://`)

// safeReport also hides known private/test IPs, which ordinary logs intentionally keep.
func (r *Redactor) reportServerLabel(host string) string {
	if host == "" {
		return ""
	}
	host = normHost(host)
	if ascii, err := idna.ToASCII(host); err == nil {
		host = ascii
	}
	return r.st.Load().label("srv", host)
}

func (r *Redactor) safeReport(raw string, extra ...string) (string, error) {
	// Hide credentials before URLs, which can otherwise consume a credential's key
	// up to the opening quote and leave its value behind in malformed log text.
	for _, x := range redactors[3:] {
		raw = x.re.ReplaceAllString(raw, x.with)
	}
	s := r.Redact(raw)
	s = strings.ReplaceAll(s, "://[скрыто]", ": [ссылка скрыта]")
	st := r.st.Load()
	known := make(map[string]string, len(st.known)+len(extra))
	for host, kind := range st.known {
		known[host] = kind
	}
	for _, host := range extra {
		host = normHost(host)
		if host == "" {
			continue
		}
		known[host] = "srv"
		if _, ok := st.known[host]; !ok {
			// Ordinary logs deliberately do not classify single-label LAN names.
			re := regexp.MustCompile(`(?i)(^|[^\p{L}\p{N}_.-])(` + regexp.QuoteMeta(host) + `)`)
			s = replaceGroup(s, re, func(string) (string, bool) { return st.label("srv", host), true })
		}
	}
	hideKnownIP := func(tok string) (string, bool) {
		host := normHost(tok)
		if kind, ok := known[host]; ok {
			return st.label(kind, host), true
		}
		return tok, false
	}
	s = replaceGroup(s, reIPv6, hideKnownIP)
	s = replaceGroup(s, reIPv4, hideKnownIP)
	s = strings.ToValidUTF8(s, "\uFFFD")
	if err := r.checkReport(s, extra...); err != nil {
		return "", err
	}
	return s, nil
}
func (r *Redactor) checkReport(s string, extra ...string) error {
	if reportLink.MatchString(s) || redactors[2].re.MatchString(s) {
		return errors.New("отчёт не сохранён: проверка удаления секретов не пройдена")
	}
	lo := strings.ToLower(s)
	for host := range r.st.Load().known {
		if host != "" && strings.Contains(lo, strings.ToLower(host)) {
			return errors.New("отчёт не сохранён: остался адрес сервера")
		}
	}
	for _, host := range extra {
		if host != "" && strings.Contains(lo, strings.ToLower(normHost(host))) {
			return errors.New("отчёт не сохранён: остался адрес сервера")
		}
	}
	return nil
}

func reportFolders(data string) []string {
	if folders := reportKnownFolders(); len(folders) > 0 {
		return append(folders, data)
	}
	home, _ := os.UserHomeDir()
	return []string{filepath.Join(home, "Desktop"), filepath.Join(home, "Downloads"), data}
}
func saveReport(text string, folders []string, now time.Time) (string, error) {
	var last error
	for _, dir := range folders {
		fi, err := os.Stat(dir)
		if err != nil || !fi.IsDir() {
			continue
		}
		// Exclusive creation prevents concurrent reports or symlinks replacing another file.
		for n := 0; n < 100; n++ {
			suffix := ""
			if n > 0 {
				suffix = fmt.Sprintf("-%d", n)
			}
			path := filepath.Join(dir, "Luch-otchet-"+now.Format("20060102-150405")+suffix+".txt")
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if os.IsExist(err) {
				continue
			}
			if err != nil {
				last = err
				break
			}
			_, err = f.WriteString(text)
			closeErr := f.Close()
			if err == nil {
				err = closeErr
			}
			if err != nil {
				_ = os.Remove(path)
				last = err
				break
			}
			return path, nil
		}
	}
	return "", fmt.Errorf("не удалось сохранить отчёт: %v", last)
}

// RevealFile only opens the report this App just saved, not an arbitrary caller path.
func (a *App) RevealFile(path string) error {
	a.reportMu.Lock()
	ok := path != "" && path == a.reportPath
	a.reportMu.Unlock()
	if !ok {
		return errors.New("сначала соберите отчёт")
	}
	return revealReportFile(path)
}

// Keep the network dial signature shared by native and SOCKS report transports.
type reportDial func(context.Context, string, string) (net.Conn, error)
