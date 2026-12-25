// Package app is the client's engine and the Wails service "App" (CONTRACT.md): it keeps
// subscriptions and settings, runs the core in proxy or TUN mode, probes servers with real
// traffic, switches away from frozen servers on its own and explains each step in Russian.
//
// Methods with exported names are what the frontend calls. Lifecycle hooks are package
// functions (Startup, Shutdown) so they are not exposed as bindings.
package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"luch/internal/brand"
	"luch/internal/core"
	"luch/internal/elevate"
	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/store"
	"luch/internal/subs"
	"luch/internal/sysproxy"
	"luch/internal/tun"
	"luch/internal/usage"
)

// Events sent to the frontend.
const (
	EventStatus        = "status"
	EventProbe         = "probe"
	EventSubscriptions = "subscriptions"
	EventLog           = "log"
)

// SysProxy is what the engine needs from internal/sysproxy.
type SysProxy interface {
	Set(sysproxy.Config) error
	Restore() error
	Recover() error
}

// Options configure an App. Zero values take defaults that suit the packaged client.
type Options struct {
	DataDir string // state, profiles, logs
	CoreDir string // xray binary (default: <exe dir>/core, else DataDir/core)
	Core    core.Core
	SingBox core.Core // second core (default sing-box in CoreDir)
	Deps    Deps
	Emit    func(event string, data any)
	Probe   prober.Options
	// Watching the active server (see monitor.go): light probes every Monitor when idle
	// (default 3 min), every MonitorActive while small traffic flows (default 45 s), none
	// while big downloads prove the server works, and at once when traffic stalls.
	Monitor       time.Duration
	MonitorActive time.Duration
	MonitorTick   time.Duration // how often traffic counters are looked at, default 5 s
	Recheck       time.Duration // pause before confirming a bad result, default 2 s
	DeadRetry     time.Duration // with no working server, how often to search again, default 2 min
	Fresh         time.Duration // probe results younger than this are trusted, default 15 min
	// GeoRetry: pauses between attempts to download the routing databases while connected;
	// the last one repeats until it works or the connection ends (default defaultGeoRetry).
	GeoRetry []time.Duration
	// GeoQuiet: downloaded databases are applied (core restart) only after traffic has
	// been nearly still this long (default 8 s; negative = at once, tests).
	GeoQuiet time.Duration
	SysProxy SysProxy
	// OpenElevated starts a session with admin rights for TUN mode (default tun.Open);
	// tun.ErrNeedAdmin turns into Status.NeedAdmin.
	OpenElevated func(ctx context.Context, o tun.Options) (tun.Elevated, error)
	// IsAdmin reports administrator rights (default elevate.IsAdmin).
	IsAdmin func() bool
	// Relaunch restarts the app as administrator and continues connecting to serverID
	// there (main.go, internal/elevate). nil = not offered on this system.
	Relaunch   func(serverID string) error
	NetworkID  func() string
	HTTPClient *http.Client // for downloads while disconnected
	// OpenLocalProxy leaves the local SOCKS/HTTP ports without a password even where no
	// system proxy is set (test lab on Linux). On Windows proxy mode they are open anyway.
	OpenLocalProxy bool
	// ApplySettings is called before settings are saved, for changes that touch Windows
	// (scheduled tasks, link registration). An error keeps the old settings.
	ApplySettings func(old, new model.Settings) error
	// OnSettings is called after settings are saved (autostart registration lives in main).
	OnSettings func(old, new model.Settings)
	Store      *store.Store
	// TunCheck proves that traffic of ordinary programs goes through the TUN after
	// connecting (default tunCheck: system DNS + HTTPS through the default route).
	TunCheck        func(ctx context.Context, timeout time.Duration) error
	TunCheckTimeout time.Duration // default 15 s
	// KeepServerNames (Windows check only): TUN connections leave server names to the core
	// to resolve, as up to 0.3.2, to measure the difference. Off in the client.
	KeepServerNames bool
	// UsedNets lists the networks and routes of this computer, to pick a free TUN subnet
	// (default: interface addresses and, on Windows, the route table; tests fake it).
	UsedNets func() []netip.Prefix
	// UIReadyFile, when set (Windows check only), gets a line once the window's page has
	// called GetStatus: proof that WebView2, the page and the Go bindings work together.
	UIReadyFile string
	// Luch is luch-core (Settings.Engine "luch"); default core/luch-core[.exe].
	Luch *core.Luch
}

// App is the Wails service.
type App struct {
	opt Options
	// hyPending: subscriptions holding Hysteria servers the previous version could not
	// parse, still to be downloaded again (hyrevive.go); hyRetried: the one retry after
	// connecting was used.
	hyPending map[string]bool
	hyRetried bool
	store     *store.Store
	logs      *logRing
	prober    *prober.Prober

	mu      sync.Mutex
	st      store.State
	status  model.Status
	conn    *connection
	saveT   *time.Timer
	redact  *Redactor
	resolve resolver
	imp     imports
	usage   *usage.Book

	connectMu sync.Mutex // one Connect/Disconnect/switch at a time
	pendMu    sync.Mutex
	pend      *pendingConnect // the Connect in progress, if any
	clicks    uint64          // Connect/Disconnect calls so far (pendMu): the last one wins
	wantOn    bool            // the last click was Connect (pendMu): restarts only then
	closing   bool            // Shutdown began (pendMu): no new connections
	warmMu    sync.Mutex      // one background address search at a time
	tunMu     sync.Mutex
	tunNow    tunNet         // TUN addressing of the current/last TUN connection (tunMu)
	warmWG    sync.WaitGroup // background address searches running (tests wait on it)
	uiReady   sync.Once
	bg        context.Context
	bgCancel  context.CancelFunc
	wg        sync.WaitGroup
}

// New builds an App; call Startup before use.
func New(o Options) (*App, error) {
	if o.DataDir == "" {
		o.DataDir = store.DataDir()
	}
	if o.CoreDir == "" {
		o.CoreDir = defaultCoreDir(o.DataDir)
	}
	if o.Core == nil {
		o.Core = &core.Xray{Dir: o.CoreDir}
	}
	if o.SingBox == nil {
		o.SingBox = &core.SingBox{Dir: o.CoreDir}
	}
	if o.Luch == nil {
		o.Luch = &core.Luch{Dir: o.CoreDir}
	}
	if o.Monitor == 0 {
		o.Monitor = 3 * time.Minute
	}
	if o.MonitorActive == 0 {
		o.MonitorActive = 45 * time.Second
	}
	if o.MonitorTick == 0 {
		o.MonitorTick = 5 * time.Second
	}
	if o.Recheck == 0 {
		o.Recheck = 2 * time.Second
	}
	if o.Fresh == 0 {
		o.Fresh = 15 * time.Minute
	}
	if o.SysProxy == nil {
		o.SysProxy = sysproxy.New(o.DataDir)
	}
	if o.OpenElevated == nil {
		o.OpenElevated = tun.Open
	}
	if o.IsAdmin == nil {
		o.IsAdmin = elevate.IsAdmin
	}
	defaultTunCheck := o.TunCheck == nil
	if o.GeoQuiet == 0 {
		o.GeoQuiet = 8 * time.Second
	}
	if o.TunCheckTimeout == 0 {
		o.TunCheckTimeout = 15 * time.Second
	}
	if o.UsedNets == nil {
		o.UsedNets = func() []netip.Prefix { return usedNets(tunName()) }
	}
	if o.NetworkID == nil {
		o.NetworkID = prober.NetworkID
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 5 * time.Minute}
	}
	if o.Emit == nil {
		o.Emit = func(string, any) {}
	}
	o.Deps = withFallbacks(o.Deps)
	st := o.Store
	if st == nil {
		var err error
		st, err = store.Open(o.DataDir)
		if err != nil {
			return nil, err
		}
	}
	a := &App{opt: o, store: st, logs: newLogRing(3000), redact: NewRedactor(nil), tunNow: defaultTunNet()}
	if defaultTunCheck {
		a.opt.TunCheck = func(ctx context.Context, d time.Duration) error {
			return tunCheck(ctx, d, a.curTun(), func(l string) { a.logf("app", "%s", l) })
		}
	}
	a.logs.redact = a.redact.Redact
	a.logs.emit = func(line string) { a.opt.Emit(EventLog, line) }
	a.prober = &prober.Prober{Core: o.Core, Opts: o.Probe, Logf: func(f string, args ...any) { a.logf("проба", f, args...) }}
	a.prober.Bridge = a.probeBridge
	a.prober.Bind = func() string {
		a.mu.Lock()
		c := a.conn
		a.mu.Unlock()
		if c != nil && c.mode == "tun" {
			return prober.DefaultInterface(tunName())
		}
		return ""
	}
	a.status = model.Status{State: model.StateOff}
	return a, nil
}

func defaultCoreDir(dataDir string) string {
	if exe, err := os.Executable(); err == nil {
		d := filepath.Join(filepath.Dir(exe), "core")
		if _, err := os.Stat(d); err == nil {
			return d
		}
	}
	return filepath.Join(dataDir, "core")
}

func withFallbacks(d Deps) Deps {
	if d.Build == nil {
		d.Build = fallbackBuild
	}
	if d.BuiltInProfile == nil {
		d.BuiltInProfile = fallbackBuiltIn
	}
	if d.ParseProfile == nil {
		d.ParseProfile = fallbackParseProfile
	}
	if d.GeoURLs == nil {
		d.GeoURLs = fallbackGeoURLs
	}
	if d.Parse == nil {
		d.Parse = func(string) ([]model.Server, error) {
			return nil, errors.New("разбор ссылок ещё не подключён")
		}
	}
	if d.Fetch == nil {
		d.Fetch = func(context.Context, model.Subscription, string) (model.Subscription, []model.Server, []model.RoutingProfile, error) {
			return model.Subscription{}, nil, nil, errors.New("загрузка подписок ещё не подключена")
		}
	}
	return d
}

// Startup loads state, restores what a crash left behind, starts background work and
// connects if AutoConnect is on.
func Startup(a *App) error {
	a.bg, a.bgCancel = context.WithCancel(context.Background())
	st, err := a.store.Load()
	if err != nil {
		a.logf("app", "%v", err)
	}
	withCountry(st.Servers) // 0.1.0 kept emoji flags in names and no Country
	migrated := liftOldHy1Gate(st.Servers)
	hySubs, hyManual := markLegacyHy(st.Servers)
	if len(hySubs) > 0 || hyManual > 0 {
		migrated++
	}
	a.mu.Lock()
	a.hyPending = map[string]bool{}
	for _, id := range hySubs {
		a.hyPending[id] = true
	}
	if migrated > 0 {
		a.st = st
		a.saveLocked()
	}
	if len(st.LabelKey) == 0 {
		st.LabelKey = make([]byte, 32)
		_, _ = rand.Read(st.LabelKey)
		a.st = st
		a.saveLocked()
	}
	a.st = st
	a.redact.SetKey(st.LabelKey)
	a.redact.SetKnown(st.Servers, st.Subscriptions, st.Profiles)
	a.mu.Unlock()
	a.logf("app", "%s %s, %s/%s, данные: %s", brand.Name, brand.Version, runtime.GOOS, runtime.GOARCH, a.store.Dir())
	if n := migrated - btoi(len(hySubs) > 0 || hyManual > 0); n > 0 {
		a.logf("app", "Hysteria 1 теперь пробная: включено сохранённых серверов: %d", n)
	}
	if hyManual > 0 {
		a.logf("подписка", "серверы Hysteria, вставленные ссылкой, прошлая версия не разобрала (%d): добавьте ссылки заново", hyManual)
	}
	if err := a.opt.SysProxy.Recover(); err != nil {
		a.logf("app", "восстановление системного прокси после сбоя: %v", err)
	}
	a.openUsage()
	a.warmAll("при запуске")
	a.wg.Add(1)
	go a.subscriptionUpdater()
	if len(hySubs) > 0 {
		a.logf("подписка", "серверы Hysteria из прошлой версии не разобраны: обновляю подписки (%d)", len(hySubs))
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.reviveHy(hySubs, "при запуске")
		}()
	}
	if st.Settings.AutoConnect {
		go func() {
			if err := a.Connect(st.Settings.ServerID); err != nil {
				a.logf("app", "автоподключение: %v", err)
			}
		}()
	}
	return nil
}

// Shutdown disconnects (system proxy and network restored) and saves state.
func Shutdown(a *App) {
	a.stopAll()
	if a.bgCancel != nil {
		a.bgCancel()
	}
	a.wg.Wait()
	a.mu.Lock()
	st := cloneState(a.st)
	if a.saveT != nil {
		a.saveT.Stop()
	}
	a.mu.Unlock()
	_ = a.store.Save(st)
	if a.usage != nil {
		_ = a.usage.Flush()
	}
}

func (a *App) logf(src, format string, args ...any) { a.logs.add(src, fmt.Sprintf(format, args...)) }

// cloneState deep-copies the state (maps and slices) for writing outside a.mu.
func cloneState(st store.State) store.State {
	b, err := json.Marshal(st)
	if err != nil {
		return st
	}
	var out store.State
	if json.Unmarshal(b, &out) != nil {
		return st
	}
	return out
}

// save writes state soon (debounced), so probe storms do not hammer the disk.
func (a *App) saveLocked() {
	a.redact.SetKnown(a.st.Servers, a.st.Subscriptions, a.st.Profiles)
	if a.saveT != nil {
		return
	}
	a.saveT = time.AfterFunc(700*time.Millisecond, func() {
		a.mu.Lock()
		st := cloneState(a.st) // probes keep writing into the maps while the file is written
		a.saveT = nil
		a.mu.Unlock()
		if err := a.store.Save(st); err != nil {
			a.logf("app", "не удалось сохранить настройки: %v", err)
		}
	})
}

func (a *App) emitSubs() { a.opt.Emit(EventSubscriptions, a.ListSubscriptions()) }

// ---- subscriptions and servers ----

// ManualSubID holds servers imported as plain links.
const ManualSubID = "manual"

// AddSubscription downloads a subscription and keeps it.
func (a *App) AddSubscription(url string) (model.Subscription, error) {
	url = strings.TrimSpace(url)
	if url == "" {
		return model.Subscription{}, errors.New("вставьте ссылку подписки")
	}
	a.mu.Lock()
	for _, s := range a.st.Subscriptions {
		if s.URL == url {
			a.mu.Unlock()
			return a.UpdateSubscription(s.ID)
		}
	}
	a.mu.Unlock()
	sub := model.Subscription{URL: url, UserAgent: brand.UserAgent(), UpdateHours: 12}
	return a.fetchAndStore(sub)
}

// UpdateSubscription downloads it again.
func (a *App) UpdateSubscription(id string) (model.Subscription, error) {
	a.mu.Lock()
	var sub model.Subscription
	found := false
	for _, s := range a.st.Subscriptions {
		if s.ID == id {
			sub, found = s, true
		}
	}
	a.mu.Unlock()
	if !found {
		return model.Subscription{}, errors.New("подписка не найдена")
	}
	return a.fetchAndStore(sub)
}

func (a *App) hwid() string {
	a.mu.Lock()
	send := a.st.Settings.SendHWID
	a.mu.Unlock()
	if !send {
		return ""
	}
	return HWID()
}

func (a *App) fetchAndStore(sub model.Subscription) (model.Subscription, error) {
	ctx, cancel := context.WithTimeout(a.ctx(), 40*time.Second)
	defer cancel()
	a.redact.SetKnown(nil, []model.Subscription{sub}, nil) // its host is hidden even in a first-fetch error
	got, servers, profiles, err := a.opt.Deps.Fetch(ctx, sub, a.hwid())
	if err != nil && len(servers) == 0 {
		a.logf("подписка", "%s: %v", nameOr(sub.Name, "подписка"), err)
		a.mu.Lock()
		for i := range a.st.Subscriptions {
			if a.st.Subscriptions[i].ID == sub.ID && sub.ID != "" {
				a.st.Subscriptions[i].LastError = err.Error()
			}
		}
		a.saveLocked()
		a.mu.Unlock()
		a.emitSubs()
		return model.Subscription{}, err
	}
	if err != nil {
		a.logf("подписка", "%s: частично: %v", nameOr(got.Name, "подписка"), err)
	}
	if got.ID == "" {
		got.ID = "s-" + prober.RandomToken(6)
	}
	for i := range servers {
		servers[i].SubID = got.ID
	}
	withCountry(servers)
	got.ServerIDs = ids(servers)
	var ready []model.RoutingProfile
	for _, p := range profiles {
		rp, perr := a.resolveProfile(ctx, p)
		if perr != nil {
			a.logf("подписка", "профиль маршрутизации из подписки: %v", perr)
			continue
		}
		ready = append(ready, rp)
	}
	profiles = ready
	a.mu.Lock()
	remap := remapIDs(filterServers(a.st.Servers, func(s model.Server) bool { return s.SubID == got.ID || (sub.ID != "" && s.SubID == sub.ID) }), servers)
	a.remapRefsLocked(remap)
	replaced := false
	for i := range a.st.Subscriptions {
		if a.st.Subscriptions[i].ID == got.ID || (sub.ID != "" && a.st.Subscriptions[i].ID == sub.ID) {
			a.st.Subscriptions[i] = got
			replaced = true
		}
	}
	if !replaced {
		a.st.Subscriptions = append(a.st.Subscriptions, got)
	}
	a.st.Servers = append(filterServers(a.st.Servers, func(s model.Server) bool { return s.SubID != got.ID && s.SubID != sub.ID }), servers...)
	for _, p := range profiles {
		a.upsertProfileLocked(p)
	}
	a.saveLocked()
	a.mu.Unlock()
	a.logf("подписка", "%s: %d серверов; %s", nameOr(got.Name, "подписка"), len(servers), subs.Summary(servers))
	a.emitSubs()
	a.warmAll("после обновления подписки")
	return got, nil
}

// remapRefsLocked moves favorites and the chosen/last server to the new IDs of the same
// servers after a download (their ID is a digest of the parsed record). Must hold a.mu.
func (a *App) remapRefsLocked(m map[string]string) {
	if len(m) == 0 {
		return
	}
	for i, id := range a.st.Settings.Favorites {
		if n, ok := m[id]; ok {
			a.st.Settings.Favorites[i] = n
		}
	}
	if n, ok := m[a.st.Settings.ServerID]; ok {
		a.st.Settings.ServerID = n
	}
	if n, ok := m[a.st.LastServerID]; ok {
		a.st.LastServerID = n
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RemoveSubscription forgets it and its servers.
func (a *App) RemoveSubscription(id string) error {
	a.mu.Lock()
	a.st.Subscriptions = slicesFilter(a.st.Subscriptions, func(s model.Subscription) bool { return s.ID != id })
	a.st.Servers = filterServers(a.st.Servers, func(s model.Server) bool { return s.SubID != id })
	a.saveLocked()
	a.mu.Unlock()
	a.emitSubs()
	return nil
}

// ListSubscriptions returns all subscriptions (the manual list included when it has servers).
func (a *App) ListSubscriptions() []model.Subscription {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]model.Subscription{}, a.st.Subscriptions...)
}

// ListServers returns the servers of a subscription ("" = all) for the interface: without
// their outbound settings, which hold the keys (UUID, passwords) the UI never needs.
func (a *App) ListServers(subID string) []model.Server {
	return forUI(a.servers(subID))
}

// servers returns full server records (with keys) for the engine.
func (a *App) servers(subID string) []model.Server {
	a.mu.Lock()
	defer a.mu.Unlock()
	if subID == "" {
		return append([]model.Server{}, a.st.Servers...)
	}
	return filterServers(a.st.Servers, func(s model.Server) bool { return s.SubID == subID })
}

func forUI(ss []model.Server) []model.Server {
	out := make([]model.Server, len(ss))
	for i, s := range ss {
		s.Outbound, s.FullConfig = nil, nil
		out[i] = s
	}
	return out
}

// ImportText takes whatever was pasted: a subscription URL or deep link becomes a
// subscription; links, base64 or JSON become servers in the "Вручную" list.
func (a *App) ImportText(text string) ([]model.Server, error) {
	t := strings.TrimSpace(text)
	if t == "" {
		return nil, errors.New("пусто")
	}
	low := strings.ToLower(t)
	if !strings.ContainsAny(t, "\n ") && (strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") ||
		strings.HasPrefix(low, "happ://add") || strings.HasPrefix(low, "incy://add")) {
		sub, err := a.AddSubscription(t)
		if err != nil {
			return nil, err
		}
		return a.ListServers(sub.ID), nil
	}
	servers, err := a.opt.Deps.Parse(t)
	if err != nil && len(servers) == 0 {
		return nil, err
	}
	withCountry(servers)
	// A link an older parser saved as unsupported got the hash of the link line as its ID
	// (links.rejected); parsed now, it gets a new ID. Each pasted line is parsed alone to
	// know which new server replaces which old record.
	fromLine := map[string]string{}
	if !strings.HasPrefix(t, "{") && !strings.HasPrefix(t, "[") {
		for _, line := range strings.Split(t, "\n") {
			line = strings.TrimSpace(line)
			if !strings.Contains(line, "://") {
				continue
			}
			if ss, _ := a.opt.Deps.Parse(line); len(ss) == 1 && ss[0].Unsupported == "" && ss[0].ID != "" {
				fromLine[ss[0].ID] = lineDigest(line)
			}
		}
	}
	a.mu.Lock()
	manual := -1
	for i, s := range a.st.Subscriptions {
		if s.ID == ManualSubID {
			manual = i
		}
	}
	if manual < 0 {
		a.st.Subscriptions = append(a.st.Subscriptions, model.Subscription{ID: ManualSubID, Name: "Вручную"})
		manual = len(a.st.Subscriptions) - 1
	}
	have := map[string]bool{}
	for _, s := range a.st.Servers {
		have[s.ID] = true
	}
	for i := range servers {
		servers[i].SubID = ManualSubID
		if servers[i].ID == "" {
			servers[i].ID = "m-" + prober.RandomToken(6)
		}
		if !have[servers[i].ID] && servers[i].Unsupported == "" {
			if j := a.oldUnsupportedLocked(servers[i], fromLine[servers[i].ID]); j >= 0 {
				old := a.st.Servers[j].ID
				a.st.Servers[j] = servers[i]
				for k, id := range a.st.Subscriptions[manual].ServerIDs {
					if id == old {
						a.st.Subscriptions[manual].ServerIDs[k] = servers[i].ID
					}
				}
				a.remapRefsLocked(map[string]string{old: servers[i].ID})
				have[servers[i].ID] = true
				continue
			}
		}
		if !have[servers[i].ID] {
			have[servers[i].ID] = true
			a.st.Servers = append(a.st.Servers, servers[i])
			a.st.Subscriptions[manual].ServerIDs = append(a.st.Subscriptions[manual].ServerIDs, servers[i].ID)
			continue
		}
		// Pasted again: a record the previous version saved as unsupported takes the new parse.
		for j := range a.st.Servers {
			if a.st.Servers[j].ID == servers[i].ID && a.st.Servers[j].SubID == ManualSubID && a.st.Servers[j].Unsupported != "" {
				a.st.Servers[j] = servers[i]
			}
		}
	}
	a.saveLocked()
	a.mu.Unlock()
	a.emitSubs()
	a.warmAll("после добавления ссылки")
	return forUI(servers), err
}

// oldUnsupportedLocked: the manual record an older version saved as unsupported for this
// newly parsed server: the one whose ID is the hash of its link line, else the only one with
// the same protocol, address, name and port. -1: none.
func (a *App) oldUnsupportedLocked(s model.Server, lineID string) int {
	full, _ := serverKeys(s)
	byKey := -1
	n := 0
	for j, o := range a.st.Servers {
		if o.SubID != ManualSubID || o.Unsupported == "" {
			continue
		}
		if lineID != "" && o.ID == lineID {
			return j
		}
		if o.Address != "" {
			if f, _ := serverKeys(o); f == full {
				byKey = j
				n++
			}
		}
	}
	if n == 1 {
		return byKey
	}
	return -1
}

// lineDigest is links.digest of a link line: the ID links.rejected gives an unsupported link.
func lineDigest(line string) string {
	h := sha256.Sum256([]byte(line))
	return hex.EncodeToString(h[:16])
}

func (a *App) subscriptionUpdater() {
	defer a.wg.Done()
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-a.bg.Done():
			return
		case <-t.C:
		}
		now := time.Now().Unix()
		for _, s := range a.ListSubscriptions() {
			if s.ID == ManualSubID || s.UpdateHours <= 0 || now-s.UpdatedAt < int64(s.UpdateHours)*3600 {
				continue
			}
			if _, err := a.UpdateSubscription(s.ID); err != nil {
				a.logf("подписка", "автообновление: %v", err)
			}
		}
	}
}

// ---- settings and profiles ----

// GetSettings returns the current settings.
func (a *App) GetSettings() model.Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.st.Settings
}

// SaveSettings stores settings; if connected and something that shapes the connection
// changed, it reconnects.
func (a *App) SaveSettings(s model.Settings) error {
	if s.Mode != "tun" && s.Mode != "proxy" {
		return errors.New("режим должен быть tun или proxy")
	}
	switch s.Fragment {
	case "", "off", "auto", "on":
	default:
		return errors.New("фрагментация: off, auto или on")
	}
	for _, r := range s.AppRules {
		if r.Action != "proxy" && r.Action != "direct" && r.Action != "block" {
			return fmt.Errorf("правило для %s: действие proxy, direct или block", r.Process)
		}
	}
	for _, r := range s.SiteRules {
		if r.Action != "proxy" && r.Action != "direct" && r.Action != "block" {
			return fmt.Errorf("правило для %s: действие proxy, direct или block", r.Value)
		}
	}
	switch s.Engine {
	case "", "xray", "luch":
	default:
		return errors.New("ядро: xray или luch")
	}
	if s.HyUpMbps < 0 || s.HyDownMbps < 0 || s.HyUpMbps > 100000 || s.HyDownMbps > 100000 {
		return errors.New("скорость Hysteria: от 0 до 100000 Мбит/с")
	}
	a.mu.Lock()
	old := a.st.Settings
	a.mu.Unlock()
	if a.opt.ApplySettings != nil {
		if err := a.opt.ApplySettings(old, s); err != nil {
			a.logf("app", "настройки не применены: %v", err)
			return err
		}
	}
	a.mu.Lock()
	old = a.st.Settings
	a.st.Settings = s
	a.saveLocked()
	connected := a.conn != nil
	// The "TUN needs administrator rights" question is stale once TUN is switched off.
	staleAsk := s.Mode != "tun" && a.status.NeedAdmin
	a.mu.Unlock()
	if staleAsk {
		a.setStatus(func(st *model.Status) { st.NeedAdmin = false })
	}
	if a.opt.OnSettings != nil {
		a.opt.OnSettings(old, s)
	}
	if connected && connectionShapeChanged(old, s) {
		// Only another server chosen: the same as Connect(server), which a click on a server
		// also calls; both together give one connection, not two in a row.
		same := old
		same.ServerID = s.ServerID
		force := connectionShapeChanged(same, s)
		go func() {
			a.logf("app", "настройки изменились, переподключаюсь")
			// Another server chosen is the person's choice (a click); other settings make
			// Luch's own restart, which never undoes a «Отключить» pressed meanwhile.
			if err := a.connectAs(s.ServerID, force, !force); err != nil {
				a.logf("app", "переподключение: %v", err)
			}
		}()
	}
	return nil
}

func connectionShapeChanged(a, b model.Settings) bool {
	if a.Mode != b.Mode || a.ProfileID != b.ProfileID || a.ServerID != b.ServerID || a.Fingerprint != b.Fingerprint || a.Fragment != b.Fragment || a.Engine != b.Engine {
		return true
	}
	// In TUN the kill switch shapes the core's own WFP leak filters; in proxy mode it is
	// only engine behaviour and needs no reconnect.
	if a.KillSwitch != b.KillSwitch && b.Mode == "tun" {
		return true
	}
	// Hysteria speeds go into the sing-box (Hysteria 1) and Xray (Hysteria 2) configs.
	if a.HyUpMbps != b.HyUpMbps || a.HyDownMbps != b.HyDownMbps {
		return true
	}
	if len(a.AppRules) != len(b.AppRules) || len(a.SiteRules) != len(b.SiteRules) {
		return true
	}
	for i := range a.AppRules {
		if a.AppRules[i] != b.AppRules[i] {
			return true
		}
	}
	for i := range a.SiteRules {
		if a.SiteRules[i] != b.SiteRules[i] {
			return true
		}
	}
	return false
}

// ListProfiles returns the built-in profile and the imported ones.
func (a *App) ListProfiles() []model.RoutingProfile {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []model.RoutingProfile{a.opt.Deps.BuiltInProfile()}
	for _, p := range a.st.Profiles {
		if p.ID != out[0].ID {
			out = append(out, p)
		}
	}
	return out
}

// ImportProfile accepts profile text (JSON, base64, happ/incy routing deep link) or an
// https URL to it. A link is downloaded first (https only, size limit) and saved only once
// it parses.
func (a *App) ImportProfile(textOrURL string) (model.RoutingProfile, error) {
	t := strings.TrimSpace(textOrURL)
	var p model.RoutingProfile
	if strings.HasPrefix(strings.ToLower(t), "https://") && !strings.ContainsAny(t, "\n ") {
		p = model.RoutingProfile{SourceURL: t}
	} else {
		var err error
		if p, err = a.opt.Deps.ParseProfile(t); err != nil {
			return model.RoutingProfile{}, err
		}
	}
	ctx, cancel := context.WithTimeout(a.ctx(), 30*time.Second)
	defer cancel()
	p, err := a.resolveProfile(ctx, p)
	if err != nil {
		return model.RoutingProfile{}, err
	}
	a.mu.Lock()
	a.upsertProfileLocked(p)
	a.saveLocked()
	a.mu.Unlock()
	return p, nil
}

// errProfileFetch never carries the URL: it may hold an access key.
var errProfileFetch = errors.New("профиль маршрутизации не скачался")

// resolveProfile downloads a profile that is only a link (SourceURL, empty Raw).
func (a *App) resolveProfile(ctx context.Context, p model.RoutingProfile) (model.RoutingProfile, error) {
	if len(p.Raw) > 0 && string(p.Raw) != "null" {
		return p, nil
	}
	if p.SourceURL == "" {
		return model.RoutingProfile{}, errors.New("профиль маршрутизации пустой")
	}
	text, err := a.fetchProfileText(ctx, p.SourceURL)
	if err != nil {
		return model.RoutingProfile{}, err
	}
	q, err := a.opt.Deps.ParseProfile(text)
	if err != nil {
		return model.RoutingProfile{}, err
	}
	if len(q.Raw) == 0 {
		return model.RoutingProfile{}, errors.New("по ссылке профиля лежит ещё одна ссылка, а не профиль")
	}
	q.SourceURL = p.SourceURL
	if p.ID != "" {
		q.ID = p.ID
	}
	return q, nil
}

const maxProfileBytes = 2 << 20

func (a *App) fetchProfileText(ctx context.Context, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("профиль маршрутизации скачивается только по https")
	}
	base := a.httpClient()
	hc := &http.Client{Transport: base.Transport, Timeout: 30 * time.Second, Jar: nil,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return errors.New("redirect off https")
			}
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errProfileFetch
	}
	req.Header.Set("User-Agent", brand.UserAgent())
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Timeout() {
			return "", fmt.Errorf("%w: сервер не ответил вовремя", errProfileFetch)
		}
		if errors.As(err, &ue) && strings.Contains(ue.Err.Error(), "redirect off https") {
			return "", fmt.Errorf("%w: перенаправление не на https", errProfileFetch)
		}
		return "", fmt.Errorf("%w: нет соединения или ошибка TLS", errProfileFetch)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: ответ %d", errProfileFetch, resp.StatusCode)
	}
	b, err := readLimited(resp.Body, maxProfileBytes)
	if err != nil {
		return "", fmt.Errorf("%w: слишком большой или оборванный ответ", errProfileFetch)
	}
	return string(b), nil
}

func (a *App) upsertProfileLocked(p model.RoutingProfile) {
	for i := range a.st.Profiles {
		if a.st.Profiles[i].ID == p.ID {
			a.st.Profiles[i] = p
			return
		}
	}
	a.st.Profiles = append(a.st.Profiles, p)
}

// ListProcesses lists running programs for per-app rules.
func (a *App) ListProcesses() ([]string, error) { return listProcesses() }

// ---- core ----

// CoreVersion returns the installed Xray version.
func (a *App) CoreVersion() (string, error) {
	return a.opt.Core.Version(a.ctx())
}

// CoreVersions lists both cores with their licences and the source of that exact version.
// UpdateCore updates Xray only; sing-box comes with the .zip.
func (a *App) CoreVersions() []model.CoreInfo {
	xv, _ := a.opt.Core.Version(a.ctx())
	sv := ""
	if a.opt.SingBox != nil {
		sv, _ = a.opt.SingBox.Version(a.ctx())
	}
	src := func(repo, tag string) string { return "https://github.com/" + repo + "/tree/" + tag }
	out := []model.CoreInfo{{Name: "xray", Version: xv, License: "MPL-2.0", SourceURL: src("XTLS/Xray-core", "v"+xv)}}
	si := model.CoreInfo{Name: "singbox", Version: sv, License: "GPL-3.0", SourceURL: src("SagerNet/sing-box", "v"+core.SingBoxVersion)}
	if sv != "" {
		si.SourceURL = src("SagerNet/sing-box", "v"+sv)
	}
	if xv == "" {
		out[0].SourceURL = src("XTLS/Xray-core", brand.CoreVersion)
	}
	out = append(out, si)
	if a.opt.Luch != nil && a.opt.Luch.Installed() {
		lv, _ := a.opt.Luch.Version(a.ctx())
		// luch-core is built from this repository (luch-core/) on the Xray-core library
		// (MPL-2.0); it comes with Luch and is not updated by UpdateCore.
		out = append(out, model.CoreInfo{Name: "luch", Version: lv, License: "MPL-2.0", SourceURL: "https://github.com/lucudar/luch/tree/main/luch-core"})
	}
	return out
}

// UpdateCore installs the newest Xray release (checked against its .dgst). While
// connected the download goes through the tunnel and the connection restarts afterwards.
func (a *App) UpdateCore() (string, error) {
	ctx, cancel := context.WithTimeout(a.ctx(), 10*time.Minute)
	defer cancel()
	hc := a.httpClient()
	tag, err := core.LatestXrayTag(ctx, hc)
	if err != nil {
		return "", err
	}
	cur, _ := a.opt.Core.Version(ctx)
	if "v"+cur == tag {
		return cur, nil
	}
	a.logf("ядро", "обновляю Xray %s → %s", cur, tag)
	v, err := core.InstallXray(ctx, hc, tag, a.opt.CoreDir)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	connected := a.conn != nil
	srv := a.st.Settings.ServerID
	a.mu.Unlock()
	if connected {
		// Restart on the new core (a plain Connect to the server already on restarts nothing).
		go func() { _ = a.reconnect(srv) }()
	}
	return v, nil
}

// ---- probes ----

// ProbeAll checks every server of a subscription ("" = all) with real traffic. Results
// arrive as "probe" events and are remembered for the current network.
func (a *App) ProbeAll(subID string) ([]model.Probe, error) {
	servers := a.servers(subID)
	if len(servers) == 0 {
		return nil, errors.New("нет серверов для проверки")
	}
	return a.probe(a.ctx(), servers), nil
}

func (a *App) probe(ctx context.Context, servers []model.Server) []model.Probe {
	return a.probeWith(ctx, a.opt.Probe, servers)
}

// probeWith probes with the person's fragmentation setting and remembers the results for
// this network.
func (a *App) probeWith(ctx context.Context, o prober.Options, servers []model.Server) []model.Probe {
	netID := a.opt.NetworkID()
	o.Fragment = a.GetSettings().Fragment
	return a.prober.ProbeWith(ctx, o, servers, func(p model.Probe) {
		a.mu.Lock()
		if a.st.Probes == nil {
			a.st.Probes = map[string]map[string]model.Probe{}
		}
		if a.st.Probes[netID] == nil {
			a.st.Probes[netID] = map[string]model.Probe{}
		}
		a.st.Probes[netID][p.ServerID] = p
		a.saveLocked()
		a.mu.Unlock()
		a.opt.Emit(EventProbe, p)
	})
}

// GetProbes returns the remembered probe of every server on the current network.
func (a *App) GetProbes() []model.Probe {
	m := a.lastProbes()
	out := make([]model.Probe, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ServerID < out[j].ServerID })
	return out
}

// lastProbes returns remembered probe results for the current network.
func (a *App) lastProbes() map[string]model.Probe {
	netID := a.opt.NetworkID()
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]model.Probe{}
	for k, v := range a.st.Probes[netID] {
		out[k] = v
	}
	return out
}

// ---- logs and diagnostics ----

// GetLogs returns the last n log lines (keys already removed).
func (a *App) GetLogs(n int) []string { return a.logs.last(n) }

// ExportDiagnostics writes a text report without keys, UUIDs or subscription URLs and
// returns its path.
func (a *App) ExportDiagnostics() (string, error) {
	var b strings.Builder
	ver, verr := a.CoreVersion()
	fmt.Fprintf(&b, "%s %s, %s/%s\n", brand.Name, brand.Version, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&b, "Xray: %s %v\n", ver, errOrEmpty(verr))
	if a.opt.SingBox != nil {
		sv, serr := a.opt.SingBox.Version(a.ctx())
		fmt.Fprintf(&b, "sing-box: %s %v\n", sv, errOrEmpty(serr))
	}
	fmt.Fprintf(&b, "Права администратора: %v\n", a.opt.IsAdmin())
	st := a.GetStatus()
	fmt.Fprintf(&b, "Статус: %s, шаг: %s, ошибка: %s, сеть закрыта: %v\n", st.State, st.Step, st.Error, st.NetBlocked)
	s := a.GetSettings()
	fmt.Fprintf(&b, "Настройки: режим=%s killswitch=%v autoconnect=%v hwid=%v fingerprint=%s fragment=%s правил приложений=%d сервер=%s\n",
		s.Mode, s.KillSwitch, s.AutoConnect, s.SendHWID, s.Fingerprint, s.Fragment, len(s.AppRules), map[bool]string{true: "авто", false: "выбран вручную"}[s.ServerID == ""])
	a.mu.Lock()
	fmt.Fprintf(&b, "Подписок: %d, серверов: %d, профилей: %d\n", len(a.st.Subscriptions), len(a.st.Servers), len(a.st.Profiles))
	byState := map[string]int{}
	type row struct{ label, fam, state, reason string }
	var rows []row
	for _, srv := range a.st.Servers {
		p := a.st.Probes[a.opt.NetworkID()][srv.ID]
		byState[nameOr(p.State, "не проверен")]++
		rows = append(rows, row{a.redact.Label(srv.Address), prober.Family(srv) + " " + srv.Protocol, nameOr(p.State, "-"), p.Reason})
	}
	a.mu.Unlock()
	fmt.Fprintf(&b, "Пробы в этой сети: %v\n", byState)
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].fam != rows[j].fam {
			return rows[i].fam < rows[j].fam
		}
		return rows[i].label < rows[j].label
	})
	b.WriteString("  (метка сервера в журнале, транспорт, результат, причина)\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "  %-12s %-28s %-8s %s\n", r.label, r.fam, r.state, r.reason)
	}
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c != nil {
		c.mu.Lock()
		fmt.Fprintf(&b, "Подключение: режим=%s ядро=%s sing-box=%v фрагментация=%v интерфейс=%q переключений=%d\n",
			c.mode, nameOr(c.server.Core, "xray"), c.sb != nil, c.fragment, c.bindIface, c.switchN)
		if c.mode == "tun" {
			fmt.Fprintf(&b, "Подсети TUN: %s\n", a.curTun())
		}
		c.mu.Unlock()
		if c.elev != nil {
			fmt.Fprintf(&b, "Kill switch (наши фильтры WFP): закрыто=%v\n", c.elev.Guard().Blocked())
		}
		if h := a.coreHealth(c); h != "" {
			fmt.Fprintf(&b, "luch-core: %s\n", h)
		}
	}
	b.WriteString("\nСеть (адаптеры, маршруты, DNS):\n")
	b.WriteString(netDiag())
	b.WriteString("\nЖурнал:\n")
	for _, l := range a.logs.last(1000) {
		b.WriteString(l + "\n")
	}
	path := filepath.Join(a.store.Dir(), "diagnostics-"+time.Now().Format("20060102-150405")+".txt")
	if err := os.WriteFile(path, []byte(a.redact.Redact(b.String())), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// ---- helpers ----

func (a *App) ctx() context.Context {
	if a.bg != nil {
		return a.bg
	}
	return context.Background()
}

func ids(ss []model.Server) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = s.ID
	}
	return out
}

func filterServers(ss []model.Server, keep func(model.Server) bool) []model.Server {
	return slicesFilter(ss, keep)
}

func slicesFilter[T any](in []T, keep func(T) bool) []T {
	out := make([]T, 0, len(in))
	for _, v := range in {
		if keep(v) {
			out = append(out, v)
		}
	}
	return out
}

func nameOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func errOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
