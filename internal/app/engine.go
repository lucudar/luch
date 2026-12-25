package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"luch/internal/brand"
	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/sysproxy"
	"luch/internal/tun"
)

// connection is one "on" session. Ports and the SOCKS password stay the same across
// server switches, so the system proxy never has to change while we switch.
type connection struct {
	ctx    context.Context
	cancel context.CancelFunc
	// auto: the server is chosen by Luch. A switch between "Авто" and a server picked by
	// hand changes it inside the running session (switchInPlace), so it is atomic.
	auto atomic.Bool
	mode string

	socksPort, httpPort, apiPort int
	user, pass                   string

	elev      tun.Elevated // TUN mode only
	bindIface string       // TUN mode: the physical interface, found before TUN starts
	sysSet    bool         // we set the system proxy
	failures  int          // consecutive restarts that did not hold

	mu       sync.Mutex
	server   model.Server
	inst     core.Instance
	sb       *singRun // second core for a sing-box server
	stats    *core.Stats
	geoReady bool
	switchN  int
	fragment bool // the running core fragments the TLS ClientHello

	// dead: the current server stopped passing traffic and nothing replaced it. The status
	// is "error" (never "on" over dead traffic) while the core stays up, so the monitor can
	// see the server come back. deadPick throttles the search for a replacement meanwhile.
	dead     bool
	deadPick time.Time
}

func (c *connection) isDead() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dead
}

func (c *connection) sysOn() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sysSet
}

func (c *connection) setSys(v bool) {
	c.mu.Lock()
	c.sysSet = v
	c.mu.Unlock()
}

// GetStatus returns the current status.
func (a *App) GetStatus() model.Status {
	if a.opt.UIReadyFile != "" {
		a.uiReady.Do(func() {
			_ = os.WriteFile(a.opt.UIReadyFile, []byte("GetStatus called by the page at "+time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
		})
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

func (a *App) setStatus(f func(s *model.Status)) {
	a.mu.Lock()
	before := a.status
	f(&a.status)
	s := a.status
	a.reportStatusLocked(before, s)
	a.mu.Unlock()
	a.opt.Emit(EventStatus, s)
}

// Step codes the interface draws as a chain (CONTRACT.md Status.step, frontend STEPS).
const (
	StepSub    = "sub"    // subscription / list of servers
	StepServer = "server" // choosing a server by probes
	StepCore   = "core"   // starting Xray
	StepNet    = "net"    // TUN adapter or system proxy
	StepCheck  = "check"  // real traffic through the server
)

// stepError carries the step at which connecting failed.
type stepError struct {
	step string
	err  error
}

func (e *stepError) Error() string { return e.err.Error() }
func (e *stepError) Unwrap() error { return e.err }

func atStep(step string, err error) error {
	if err == nil {
		return nil
	}
	var se *stepError
	if errors.As(err, &se) {
		return err
	}
	return &stepError{step: step, err: err}
}

func stepOf(err error, def string) string {
	var se *stepError
	if errors.As(err, &se) {
		return se.step
	}
	return def
}

// step moves the status to a step; text is the Russian line for the log.
func (a *App) step(state, code, text string) {
	a.logf("app", "%s", text)
	a.setStatus(func(s *model.Status) {
		s.State = state
		s.Step = code
		if state != model.StateError && state != model.StateSwitching {
			s.Error = ""
		}
	})
	a.reportHistory.stage(time.Now(), code, a.redact.Redact(text))
}

// pendingConnect is a Connect in progress. A Connect to another server and Disconnect
// cancel it at once instead of waiting for it (0.3.2 queued them on connectMu: a click on a
// server connected, then the queued second Connect tore that connection down and started
// over); a Connect to the same server waits for it and shares its result, but only while
// it is live: an attempt cancelled by Disconnect is never joined. The last click wins, also
// when a Disconnect and a newer Connect wait for connectMu together (App.clicks).
type pendingConnect struct {
	serverID string
	cancel   context.CancelFunc
	done     chan struct{}
	err      error
	// cancelled: a newer Connect or Disconnect took over; this attempt ends quietly.
	cancelled bool
}

// Connect turns the VPN on. serverID "" means auto: the server is chosen by real traffic.
// Already connected (or connecting) to this server: nothing restarts.
func (a *App) Connect(serverID string) error { return a.connect(serverID, false) }

// connect is a click: force restarts even a connection to the same server.
func (a *App) connect(serverID string, force bool) error { return a.connectAs(serverID, force, true) }

// reconnect is Luch's own restart (settings or core changed): not a click. It runs only
// while the person wants the VPN on, and never undoes «Отключить».
func (a *App) reconnect(serverID string) error { return a.connectAs(serverID, true, false) }

func (a *App) connectAs(serverID string, force, click bool) error {
	a.pendMu.Lock()
	if a.closing {
		a.pendMu.Unlock()
		return nil // the program is exiting: no new connections
	}
	if click {
		a.clicks++ // the last click wins (Connect or Disconnect)
		a.wantOn = true
	} else if !a.wantOn {
		a.pendMu.Unlock()
		a.logf("app", "переподключение не нужно: VPN выключен")
		return nil
	}
	if p := a.pend; p != nil {
		if p.serverID == serverID && !force && !p.cancelled {
			a.pendMu.Unlock()
			a.logf("app", "подключение к этому серверу уже идёт")
			<-p.done
			a.pendMu.Lock()
			err := p.err
			a.pendMu.Unlock()
			return err
		}
		p.cancelled = true
		p.cancel()
		a.logf("app", "отменяю идущее подключение")
	} else if !force && a.alreadyOn(serverID) {
		a.pendMu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(a.ctx())
	p := &pendingConnect{serverID: serverID, cancel: cancel, done: make(chan struct{})}
	a.pend = p
	a.pendMu.Unlock()

	err := a.connectAttempt(p, ctx, cancel, serverID)

	a.pendMu.Lock()
	if a.pend == p {
		a.pend = nil
	}
	if p.cancelled {
		err = nil // replaced or switched off: not an error for the person
	}
	p.err = err
	a.pendMu.Unlock()
	close(p.done)
	return err
}

// alreadyOn: connected and working on serverID ("" = auto), nothing to do.
func (a *App) alreadyOn(serverID string) bool {
	a.mu.Lock()
	c := a.conn
	state := a.status.State
	a.mu.Unlock()
	if c == nil || c.ctx.Err() != nil || state != model.StateOn || c.isDead() {
		return false
	}
	if serverID == "" {
		return c.auto.Load()
	}
	c.mu.Lock()
	id := c.server.ID
	c.mu.Unlock()
	return !c.auto.Load() && id == serverID
}

func (a *App) isCancelled(p *pendingConnect) bool {
	a.pendMu.Lock()
	defer a.pendMu.Unlock()
	return p.cancelled
}

func (a *App) connectAttempt(p *pendingConnect, ctx context.Context, cancel context.CancelFunc, serverID string) error {
	a.connectMu.Lock()
	defer a.connectMu.Unlock()
	a.pendMu.Lock()
	closing := a.closing
	a.pendMu.Unlock()
	if ctx.Err() != nil || closing {
		cancel()
		return context.Canceled // replaced, switched off or exiting while waiting: nothing was started
	}
	if c := a.reusable(serverID); c != nil {
		return a.switchInPlace(p, ctx, cancel, c, serverID)
	}
	// Not reusable (another mode, TUN <-> proxy): the old connection goes, but with the
	// kill switch on its closed filters (or the system proxy at its dead port) are held
	// until the new connection has closed the network its own way (releaseHeld).
	pre := a.preCloseForTun(ctx, serverID)
	a.replaceLocked()

	a.mu.Lock()
	settings := a.st.Settings
	settings.ServerID = serverID
	a.st.Settings.ServerID = serverID
	a.saveLocked()
	a.mu.Unlock()

	c := &connection{ctx: ctx, cancel: cancel, mode: settings.Mode}
	c.auto.Store(serverID == "")
	var tried model.Server
	fail := func(err error) error {
		cancel()
		a.teardown(c, false)
		if tried.Address != "" {
			a.resolve.forget(a.dialHosts(tried)...) // look the name up again next time
		}
		if a.isCancelled(p) {
			a.logf("app", "подключение отменено")
			return err
		}
		held := a.heldNet()
		a.setStatus(func(s *model.Status) {
			s.State = model.StateError
			s.Step = stepOf(err, StepCore)
			s.Error = err.Error() + heldNote(held)
			s.NetBlocked = held
			s.Up, s.Down = 0, 0
		})
		a.logf("app", "ошибка: %v", err)
		return err
	}
	heldNow := a.heldNet()
	a.setStatus(func(s *model.Status) {
		*s = model.Status{State: model.StateConnecting, Step: StepSub, UpTotal: s.UpTotal, DownTotal: s.DownTotal, NetBlocked: heldNow}
	})

	if c.mode != "tun" && pre.done && pre.elev != nil {
		_ = pre.elev.Close() // the mode changed again meanwhile: not needed
		pre = preTun{}
	}
	if c.mode == "tun" {
		c.bindIface = prober.DefaultInterface(tunName())
		var elev tun.Elevated
		var err error
		if pre.done {
			elev, err = pre.elev, pre.err
		} else {
			a.warmServers(ctx, serverID)
			tn := a.chooseTun()
			elev, err = a.opt.OpenElevated(ctx, tun.Options{Apps: a.coreApps(), TunName: tunName(), TunLocal: tn.prefixes()})
		}
		if errors.Is(err, tun.ErrNeedAdmin) {
			// Not an error: a question to the person (restart as administrator).
			cancel()
			held := a.heldNet()
			a.setStatus(func(s *model.Status) {
				*s = model.Status{State: model.StateOff, ServerID: serverID, NeedAdmin: true, UpTotal: s.UpTotal, DownTotal: s.DownTotal}
				if held {
					// The kill switch still holds the network closed (the previous
					// connection's): not "off", so «Отключить» is there to open it.
					s.State, s.NetBlocked = model.StateError, true
					s.Error = "Для TUN нужны права администратора." + heldNote(true)
				}
			})
			a.logf("app", "TUN: нужны права администратора, спрашиваю, перезапустить ли Luch от администратора")
			return nil
		}
		if err != nil {
			return fail(atStep(StepNet, fmt.Errorf("режим TUN: %w", err)))
		}
		c.elev = elev
	}

	if _, err := a.opt.Core.Version(ctx); err != nil {
		return fail(atStep(StepCore, fmt.Errorf("ядро Xray не найдено рядом с программой (папка core): %w", err)))
	}
	ports, err := prober.FreePorts(3)
	if err != nil {
		return fail(err)
	}
	c.socksPort, c.httpPort, c.apiPort = ports[0], ports[1], ports[2]
	if c.mode == "tun" || (!sysproxy.Supported() && !a.opt.OpenLocalProxy) {
		c.user, c.pass = prober.RandomToken(8), prober.RandomToken(16)
	}
	// Windows' system proxy has no place for a password, so in proxy mode the local
	// ports stay open to programs on this PC (random ports, 127.0.0.1 only). The UI says so.

	var server model.Server
	if c.auto.Load() {
		server, err = a.pickServer(ctx, nil, "")
	} else {
		server, err = a.serverByID(serverID)
	}
	if err != nil {
		return fail(atStep(StepServer, err))
	}
	tried = server
	if err := a.startOn(c, server); err != nil {
		return fail(atStep(StepCore, err))
	}
	if c.mode == "tun" {
		// The core runs; now prove that traffic of ordinary programs really goes through
		// the TUN adapter (it exists, its DNS answers, connections leave from its address).
		// Until then the status is not "on". If not within TunCheckTimeout, everything is
		// rolled back (adapter, routes and filters go with the core and our WFP session)
		// and the reason is shown.
		a.step(model.StateConnecting, StepCheck, "Проверяю, что трафик программ идёт через TUN")
		if err := a.checkTun(ctx, c); err != nil {
			a.logf("app", "TUN не пропустил трафик, откатываю: %v", err)
			rolled := "Всё отключено, интернет работает как до подключения"
			if a.ksOn() {
				rolled = "Подключение отменено"
			}
			if cd := (errCoreDied{}); errors.As(err, &cd) {
				return fail(atStep(StepCore, fmt.Errorf("%w. %s", cd, rolled)))
			}
			return fail(atStep(StepCheck, fmt.Errorf("TUN поднялся, но трафик через него не пошёл за %d с: %w. %s; режим «Системный прокси» должен работать", int(a.opt.TunCheckTimeout.Seconds()), err, rolled)))
		}
		// With the kill switch on, startOn closed the network with our own filters before
		// the core started, so this check already ran under them.
	}
	if c.mode == "proxy" {
		err := a.opt.SysProxy.Set(sysproxy.Config{HTTP: fmt.Sprintf("127.0.0.1:%d", c.httpPort), Socks: fmt.Sprintf("127.0.0.1:%d", c.socksPort), Bypass: sysproxy.DefaultBypass})
		switch {
		case errors.Is(err, sysproxy.ErrUnsupported):
			a.logf("app", "системный прокси здесь не ставится: программы подключаются к SOCKS 127.0.0.1:%d или HTTP 127.0.0.1:%d", c.socksPort, c.httpPort)
		case err != nil:
			return fail(atStep(StepNet, fmt.Errorf("не удалось включить системный прокси: %w", err)))
		default:
			c.setSys(true)
		}
		// The system proxy points at the new connection: the previous connection's closed
		// filters (TUN -> proxy with the kill switch) are no longer needed.
		a.releaseHeld("прокси нового подключения включён", !c.sysOn())
	}
	a.mu.Lock()
	a.conn = c
	a.st.LastServerID = server.ID
	a.saveLocked()
	a.mu.Unlock()
	a.setStatus(func(s *model.Status) {
		s.State = model.StateOn
		s.ServerID = server.ID
		s.Since = time.Now().Unix()
		s.Step = ""
		s.Error = ""
		s.NetBlocked = false
	})
	a.logf("app", "подключено через %s (%s)", nameOr(server.Name, "сервер"), prober.Family(server))
	go a.watch(c)
	go a.monitor(c)
	go a.statsLoop(c)
	go a.luchWatch(c)
	c.mu.Lock()
	geoOK := c.geoReady
	c.mu.Unlock()
	if !geoOK {
		go a.fetchGeo(c)
	}
	if ids := a.hyRetryAfterConnect(); len(ids) > 0 {
		// Once per launch: the subscription host may answer only through the VPN.
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.reviveHy(ids, "через VPN")
		}()
	}
	return nil
}

// reusable returns the running connection when the next one can reuse it: the same mode
// (auto <-> manual is changed inside the session; a core that exited, froze or is between
// restarts is restarted inside it by switchTo). Then a click on another server or a changed setting
// changes the core inside the session (switchInPlace -> switchTo: luch-core in place,
// xray.exe a new process) instead of tearing the session down: our kill switch filters stay
// closed the whole time (0.3.4 opened them for a moment on every manual switch: teardown
// lifted the guard before the new connection closed it again, and windows-check corecmp saw
// packets leave the physical adapter), the local ports stay, and with luch-core the TUN
// adapter too. Must hold connectMu.
func (a *App) reusable(serverID string) *connection {
	a.mu.Lock()
	c := a.conn
	settings := a.st.Settings
	a.mu.Unlock()
	if c == nil || c.ctx.Err() != nil || c.mode != settings.Mode {
		return nil
	}
	if c.mode == "tun" && c.elev == nil {
		return nil
	}
	// The core may be gone (exited, or nil between cores after a failed restart) or frozen
	// (dead): switchTo then starts a new core inside the session (see switchTo), with the
	// kill switch held, instead of a teardown that would open the network for a moment.
	return c
}

// switchInPlace is connectAttempt for a running connection (reusable): the server (or
// settings) change is applied with switchTo, which tries luch-core in place first and
// otherwise starts a new core with the kill switch held. A failure ends the connection with
// the error, as a failed connect does.
func (a *App) switchInPlace(p *pendingConnect, ctx context.Context, cancel context.CancelFunc, c *connection, serverID string) error {
	defer cancel() // this attempt's own context is not the connection's
	a.mu.Lock()
	a.st.Settings.ServerID = serverID
	a.saveLocked()
	a.mu.Unlock()
	var server model.Server
	var err error
	auto := serverID == ""
	if auto {
		server, err = a.pickServer(ctx, nil, "")
	} else {
		server, err = a.serverByID(serverID)
	}
	if err == nil && ctx.Err() == nil {
		if c.auto.Swap(auto) != auto {
			a.logf("app", "выбор сервера: %s, в том же сеансе", map[bool]string{true: "«Авто»", false: "вручную"}[auto])
		}
		err = a.switchToCtx(ctx, c, server, "Переключаю: "+nameOr(server.Name, server.Address))
	}
	if err == nil && ctx.Err() == nil {
		return nil
	}
	if a.isCancelled(p) {
		// A newer click (Connect or «Отключить») replaces this one and handles the connection.
		return context.Canceled
	}
	if err == nil {
		err = ctx.Err()
	}
	a.mu.Lock()
	if a.conn == c {
		a.conn = nil
	}
	a.mu.Unlock()
	c.cancel()
	a.teardown(c, false)
	held := a.heldNet()
	a.setStatus(func(s *model.Status) {
		s.State = model.StateError
		s.Step = stepOf(err, StepCore)
		s.Error = err.Error() + heldNote(held)
		s.NetBlocked = held
		s.Up, s.Down = 0, 0
	})
	a.logf("app", "ошибка: %v", err)
	return err
}

// Disconnect turns the VPN off and always opens the network. A Connect in progress is
// cancelled at once, and so is a running switch or restart, so the button works right away.
func (a *App) Disconnect() error {
	a.pendMu.Lock()
	a.clicks++
	a.wantOn = false
	mine := a.clicks
	if p := a.pend; p != nil {
		p.cancelled = true
		p.cancel()
		a.pend = nil // a new Connect to the same server starts afresh, it does not join this one
	}
	a.mu.Lock()
	if c := a.conn; c != nil {
		c.cancel()
	}
	a.mu.Unlock()
	a.pendMu.Unlock()
	a.connectMu.Lock()
	defer a.connectMu.Unlock()
	a.pendMu.Lock()
	newer := a.clicks != mine && !a.closing
	a.pendMu.Unlock()
	if newer {
		// «Подключиться» was pressed after this «Отключить»: that Connect replaces the old
		// connection itself (or has already); tearing down now would undo the newer click.
		a.logf("app", "после «Отключить» уже нажато «Подключиться»: отключение не нужно")
		return nil
	}
	a.disconnectLocked(true)
	return nil
}

// stopAll, on exit: always tears the connection down (system proxy, core, kill switch) and
// lets no new connection start after it, whatever clicks or restarts are queued.
func (a *App) stopAll() {
	a.pendMu.Lock()
	a.closing = true
	a.wantOn = false
	a.clicks++
	if p := a.pend; p != nil {
		p.cancelled = true
		p.cancel()
		a.pend = nil
	}
	a.mu.Lock()
	if c := a.conn; c != nil {
		c.cancel()
	}
	a.mu.Unlock()
	a.pendMu.Unlock()
	a.connectMu.Lock()
	defer a.connectMu.Unlock()
	a.disconnectLocked(true)
}

func (a *App) disconnectLocked(announce bool) {
	a.mu.Lock()
	c := a.conn
	a.conn = nil
	a.mu.Unlock()
	if c != nil {
		c.cancel()
		a.teardown(c, true)
		a.logf("app", "отключено")
	}
	held := a.releaseHeld("«Отключить» или выход", true)
	if announce || c != nil || held {
		a.setStatus(func(s *model.Status) {
			*s = model.Status{State: model.StateOff, UpTotal: s.UpTotal, DownTotal: s.DownTotal}
		})
	}
}

// teardown stops the core and restores the system. openNet=true also lifts the kill switch.
func (a *App) teardown(c *connection, openNet bool) {
	c.mu.Lock()
	inst, stats, sb := c.inst, c.stats, c.sb
	c.inst, c.stats, c.sb = nil, nil, nil
	c.mu.Unlock()
	if stats != nil {
		stats.Close()
	}
	if inst != nil {
		_ = inst.Stop()
	}
	if sb != nil {
		_ = sb.inst.Stop()
	}
	keep := !openNet && a.ksOn()
	if c.sysOn() {
		if keep {
			// Kill switch: the system proxy keeps pointing at the stopped core's port, so
			// programs that follow it stay off the network until the next connection or
			// «Отключить» (releaseHeld).
			a.hold(nil, true)
		} else if err := a.opt.SysProxy.Restore(); err != nil {
			a.logf("app", "не удалось вернуть системный прокси: %v", err)
		}
		c.setSys(false)
	}
	if c.elev != nil {
		switch {
		case keep && c.elev.Guard().Blocked():
			// Kill switch: our filters stay closed after this connection (a failed switch,
			// TUN -> proxy, a failed connect): only «Отключить», exit or the next
			// connection's own closed filters lift them.
			a.hold(c.elev, false)
		default:
			if openNet {
				_ = c.elev.Guard().Unblock()
			}
			_ = c.elev.Close()
		}
		c.elev = nil
	}
}

func (a *App) serverByID(id string) (model.Server, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.st.Servers {
		if s.ID == id {
			if s.Unsupported != "" {
				return model.Server{}, fmt.Errorf("сервер %s не поддерживается: %s", s.Name, s.Unsupported)
			}
			return s, nil
		}
	}
	return model.Server{}, errors.New("сервер не найден, обновите подписку")
}

// pickServer chooses the best server by real traffic on this network. Servers of the
// families in avoid go last; exclude is skipped entirely.
func (a *App) pickServer(ctx context.Context, avoid map[string]bool, exclude string) (model.Server, error) {
	all := filterServers(a.servers(""), func(s model.Server) bool { return s.Unsupported == "" && s.ID != exclude })
	if len(all) == 0 {
		return model.Server{}, atStep(StepSub, errors.New("нет серверов: добавьте подписку или ссылку"))
	}
	probes := a.lastProbes()
	now := time.Now().Unix()
	fresh := func(p model.Probe) bool { return p.At > 0 && now-p.At < int64(a.opt.Fresh.Seconds()) }

	ranked := prober.Rank(all, probes, avoid)
	// Trust a fresh good result only if it is the top of the ranking. A last-resort server
	// (Hysteria 1) on top means the others looked bad: check them all again first.
	if p := probes[ranked[0].ID]; fresh(p) && prober.Usable(p.State) && !avoid[prober.Family(ranked[0])] && !prober.LastResort(ranked[0]) {
		return a.confirm(ctx, ranked, probes, avoid)
	}
	a.step(currentState(a), StepServer, fmt.Sprintf("Проверяю серверы реальным трафиком (%d)", len(all)))
	toProbe := ranked
	if len(toProbe) > 40 {
		toProbe = toProbe[:40]
	}
	res := a.probe(ctx, toProbe)
	for _, p := range res {
		probes[p.ServerID] = p
	}
	ranked = prober.Rank(all, probes, avoid)
	if best, ok := firstUsable(ranked, probes); ok {
		return best, nil
	}
	return model.Server{}, noServerError(res)
}

// confirm re-probes the top candidates (up to 3) before trusting a remembered result.
func (a *App) confirm(ctx context.Context, ranked []model.Server, probes map[string]model.Probe, avoid map[string]bool) (model.Server, error) {
	n := min(3, len(ranked))
	a.step(currentState(a), StepServer, "Проверяю лучшие серверы")
	res := a.probe(ctx, ranked[:n])
	for _, p := range res {
		probes[p.ServerID] = p
	}
	for _, s := range prober.Rank(ranked[:n], probes, avoid) {
		if prober.Usable(probes[s.ID].State) {
			return s, nil
		}
	}
	// The remembered results went stale: check everything.
	a.step(currentState(a), StepServer, fmt.Sprintf("Проверяю серверы реальным трафиком (%d)", len(ranked)))
	res = a.probe(ctx, ranked)
	for _, p := range res {
		probes[p.ServerID] = p
	}
	if best, ok := firstUsable(prober.Rank(ranked, probes, avoid), probes); ok {
		return best, nil
	}
	return model.Server{}, noServerError(res)
}

// firstUsable is the best ranked server whose probe passed. Servers left unprobed (beyond
// the first 40) can rank above a last-resort one without having passed anything.
func firstUsable(ranked []model.Server, probes map[string]model.Probe) (model.Server, bool) {
	for _, s := range ranked {
		if prober.Usable(probes[s.ID].State) {
			return s, true
		}
	}
	return model.Server{}, false
}

func currentState(a *App) string {
	s := a.GetStatus().State
	if s == model.StateOn || s == model.StateSwitching {
		return model.StateSwitching
	}
	return model.StateConnecting
}

func noServerError(res []model.Probe) error {
	count := map[string]int{}
	reason := ""
	for _, p := range res {
		count[p.State]++
		if reason == "" && p.Reason != "" {
			reason = p.Reason
		}
	}
	parts := []string{}
	for _, st := range []string{model.ProbeFrozen, model.ProbeBlocked, model.ProbeDown, model.ProbeUnknown} {
		if count[st] > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", stateRu(st), count[st]))
		}
	}
	msg := "ни один сервер не пропускает трафик (" + strings.Join(parts, ", ") + ")"
	if reason != "" {
		msg += ". Например: " + reason
	}
	return errors.New(msg)
}

func stateRu(s string) string {
	switch s {
	case model.ProbeOK:
		return "работает"
	case model.ProbeSlow:
		return "медленно"
	case model.ProbeFrozen:
		return "заморожены"
	case model.ProbeBlocked:
		return "заблокированы"
	case model.ProbeDown:
		return "недоступны"
	}
	return "не оценить"
}

// startOn builds the config for server and starts the core on the connection's ports.
// plan is everything a core needs for one server: the config, the sing-box process in
// front of a sing-box server, and what shapes the status afterwards.
type plan struct {
	server  model.Server
	cfg     []byte
	sb      *singRun
	useFrag bool
	ready   bool
	geoDir  string
	luch    bool // carried by luch-core (Settings.Engine "luch" and the binary is there)
}

func (p *plan) stopSB() {
	if p.sb != nil {
		_ = p.sb.inst.Stop()
	}
}

// useLuch: the connection should run on luch-core.
func (a *App) useLuch(s model.Settings) bool {
	if s.Engine != "luch" {
		return false
	}
	if a.opt.Luch == nil || !a.opt.Luch.Installed() {
		a.logf("app", "ядро luch-core не найдено в папке core: работаю на xray.exe")
		return false
	}
	return true
}

func (a *App) startOn(c *connection, server model.Server) error {
	p, err := a.planFor(c, server)
	if err != nil {
		return err
	}
	return a.launch(c, p)
}

// planFor builds the config for server (and starts sing-box in front of a sing-box server).
func (a *App) planFor(c *connection, server model.Server) (*plan, error) {
	a.step(currentState(a), StepCore, "Запускаю ядро: "+nameOr(server.Name, server.Address))
	a.mu.Lock()
	settings := a.st.Settings
	a.mu.Unlock()
	// Fragment "auto": on only for a server that, on this network, works with it and froze
	// without it (Probe.Fragment).
	useFrag := settings.Fragment == "on" && prober.FragmentEligible(server)
	if settings.Fragment == "auto" {
		useFrag = a.lastProbes()[server.ID].Fragment && prober.FragmentEligible(server)
	}
	if useFrag {
		settings.Fragment = "on"
	} else {
		settings.Fragment = "off"
	}
	if c.mode != "tun" && len(settings.AppRules) > 0 {
		// Per-app rules need TUN; in proxy mode they are kept but not applied.
		settings.AppRules = nil
	}
	profile := a.profileFor(settings.ProfileID)
	geoDir := a.geoDir(profile)
	ready := geoReady(geoDir)
	c.mu.Lock()
	c.geoReady = ready
	c.mu.Unlock()
	p := &plan{server: server, useFrag: useFrag, ready: ready, geoDir: geoDir, luch: a.useLuch(settings)}
	xserver := server
	if isSingbox(server) {
		sset := settings
		sset.Mode = c.mode
		var err error
		p.sb, err = a.startSingbox(c.ctx, server, sset, c.bindIface, func(l string) { a.logs.add("sing-box", l) })
		if err != nil {
			return nil, err
		}
		xserver = p.sb.bridged
	}
	in := BuildInput{Server: xserver, Settings: settings, Profile: profile,
		SocksPort: c.socksPort, HTTPPort: c.httpPort, User: c.user, Pass: c.pass, APIPort: c.apiPort}
	if p.sb != nil {
		in.ServerIP = p.sb.serverIP
	} else if c.mode == "tun" && !a.opt.KeepServerNames {
		in.ServerIP, in.ServerIPs = a.serverIPs(c.ctx, server)
	} else if len(a.dialHosts(server)) > 0 {
		a.logf("app", "адрес сервера задан именем: его ищет ядро")
	} else {
		a.logf("app", "адрес сервера задан IP: имя искать не нужно")
	}
	if ready {
		in.GeoDir = geoDir
	}
	if c.mode == "tun" {
		in.TunName = tunName()
	}
	cfg, err := a.opt.Deps.Build(in)
	if err == nil && in.TunName != "" {
		cfg, err = withTunNet(cfg, a.curTun())
	}
	if err != nil {
		p.stopSB()
		return nil, fmt.Errorf("не удалось собрать конфиг: %w", err)
	}
	p.cfg = cfg
	return p, nil
}

// launch starts a new core process for p.
func (a *App) launch(c *connection, p *plan) error {
	server, cfg, sb, useFrag, ready := p.server, p.cfg, p.sb, p.useFrag, p.ready
	stopSB := p.stopSB
	a.mu.Lock()
	settings := a.st.Settings
	a.mu.Unlock()
	var runner core.Runner
	if p.luch {
		// luch-core validates the config itself when it starts: no separate test process.
		l := &core.Luch{Dir: a.opt.Luch.Dir, AssetDir: a.opt.Luch.AssetDir}
		if ready {
			l.AssetDir = p.geoDir
		}
		runner = l.Runner()
	} else {
		x, isXray := a.opt.Core.(*core.Xray)
		if isXray && ready {
			x = &core.Xray{Dir: x.Dir, AssetDir: p.geoDir}
		}
		if isXray {
			if err := x.Test(c.ctx, cfg); err != nil {
				stopSB()
				return err
			}
			runner = x.Runner()
		} else {
			if err := a.opt.Core.Test(c.ctx, cfg); err != nil {
				stopSB()
				return err
			}
			runner = a.opt.Core.Runner()
		}
	}
	// With the kill switch on, our filters close the network before the core creates the
	// TUN and its routes, so there is no moment when the routes lead to the TUN and the
	// switch is open. Rather no connection than one without the switch.
	if c.mode == "tun" && settings.KillSwitch && c.elev != nil && !a.sessionGuard(c) {
		stopSB()
		return errors.New("kill switch: не удалось закрыть сеть вне туннеля, подключение отменено")
	}
	if c.mode == "tun" && settings.KillSwitch && c.elev != nil {
		// This connection's own filters hold the network closed now: the previous
		// connection's (held through a failure or a mode change) can go. Before the core
		// starts: their permits name the previous TUN, and they would block this one.
		a.releaseHeld("фильтры нового TUN закрыли сеть", true)
	}
	t0 := time.Now()
	coreName := "xray"
	if p.luch {
		coreName = "luch-core"
	}
	inst, err := runner.Start(c.ctx, cfg, func(l string) { a.logs.add(coreName, l) })
	if err != nil {
		stopSB()
		return err
	}
	if err := prober.WaitPorts(c.ctx, []int{c.socksPort, c.httpPort}, inst, 15*time.Second); err != nil {
		_ = inst.Stop()
		stopSB()
		return fmt.Errorf("ядро не запустилось: %w", err)
	}
	a.logf("app", "ядро %s запущено за %d мс", coreName, time.Since(t0).Milliseconds())
	if sb != nil {
		a.watchSingbox(c, sb, inst)
	}
	st, err := core.DialStats(c.apiPort)
	if err != nil {
		a.logf("app", "счётчики трафика недоступны: %v", err)
	}
	c.mu.Lock()
	c.server, c.inst, c.stats, c.fragment, c.sb = server, inst, st, useFrag, sb
	c.mu.Unlock()
	a.afterStart(server, useFrag, ready)
	return nil
}

func (a *App) afterStart(server model.Server, useFrag, ready bool) {
	if useFrag {
		a.logf("app", "фрагментация TLS включена для %s", nameOr(server.Name, "сервера"))
	}
	if !ready {
		a.setStatus(func(s *model.Status) {
			s.Notice = "Геобазы ещё не загружены: часть российских сайтов может идти через VPN"
		})
	} else {
		a.setStatus(func(s *model.Status) { s.Notice = "" })
	}
}

// watchSingbox: sing-box dying is a core crash too. With xray.exe, stopping Xray hands it
// to watch/recover. With luch-core only sing-box is started again (restartSame applies
// the same server in place): the TUN adapter and the core stay.
func (a *App) watchSingbox(c *connection, sb *singRun, xi core.Instance) {
	go func() {
		select {
		case <-sb.inst.Done():
			c.mu.Lock()
			still := c.inst == xi && c.sb == sb
			c.mu.Unlock()
			if !still || !a.isCurrent(c) {
				return
			}
			a.logf("app", "sing-box остановился: %v", sb.inst.Err())
			if _, hot := xi.(core.Applier); hot {
				go func() {
					if err := a.restartSame(c, "sing-box остановился, запускаю его снова"); err != nil {
						a.logf("app", "sing-box не перезапустился: %v", err)
						_ = xi.Stop()
					}
				}()
				return
			}
			_ = xi.Stop()
		case <-xi.Done():
		}
	}()
}

// applyHot moves the running luch-core to server in place: the TUN adapter, DNS, ports,
// the process and the flows on unchanged outbounds (direct) stay. handled=false: the
// connection is not on luch-core or the change needs a new process (the caller restarts
// the core as before); handled with an error: the config was refused, the core still runs
// the previous one.
func (a *App) applyHot(ctx context.Context, c *connection, server model.Server) (handled bool, err error) {
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	ap, ok := inst.(core.Applier)
	if !ok {
		return false, nil
	}
	select {
	case <-ap.Done():
		return false, nil
	default:
	}
	a.mu.Lock()
	settings := a.st.Settings
	a.mu.Unlock()
	if !a.useLuch(settings) {
		return false, nil
	}
	t0 := time.Now()
	p, err := a.planFor(c, server)
	if err != nil {
		return true, err
	}
	asset := ""
	if p.ready {
		asset = p.geoDir
	}
	actx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { // the connection's end (Disconnect, exit) cancels it too
		select {
		case <-c.ctx.Done():
			stop()
		case <-actx.Done():
		}
	}()
	res, err := ap.Apply(actx, p.cfg, asset)
	var rs *core.RestartError
	if errors.As(err, &rs) {
		p.stopSB()
		a.logf("app", "luch-core: изменение требует нового процесса (%s), перезапускаю ядро", rs.Reason)
		return false, nil
	}
	if err != nil {
		p.stopSB()
		return true, fmt.Errorf("luch-core не принял конфиг, работает прежний: %w", err)
	}
	c.mu.Lock()
	oldSB := c.sb
	c.server, c.fragment, c.sb = server, p.useFrag, p.sb
	c.mu.Unlock()
	if oldSB != nil {
		_ = oldSB.inst.Stop()
	}
	if p.sb != nil {
		a.watchSingbox(c, p.sb, inst)
	}
	a.afterStart(server, p.useFrag, p.ready)
	a.logf("app", "luch-core: сменил на месте за %d мс (в ядре %.1f мс; заменены %v, убраны %v), TUN и процесс те же",
		time.Since(t0).Milliseconds(), res.Ms, res.Replaced, res.Removed)
	return true, nil
}

func tunName() string { return brand.Name }

func (a *App) profileFor(id string) model.RoutingProfile {
	for _, p := range a.ListProfiles() {
		if p.ID == id {
			return p
		}
	}
	return a.opt.Deps.BuiltInProfile()
}

// geoDir is the profile's own folder for geoip.dat / geosite.dat.
func (a *App) geoDir(p model.RoutingProfile) string { return GeoDir(a.store.Dir(), p) }

// GeoDir is the folder of a profile's databases inside the data folder.
func GeoDir(dataDir string, p model.RoutingProfile) string {
	id := p.ID
	if id == "" {
		id = "builtin"
	}
	id = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, id)
	return filepath.Join(dataDir, "profiles", id)
}

// fetchGeo downloads the profile's databases through the running tunnel, then restarts
// the core with the full routing. A failed download is retried with growing pauses
// (Options.GeoRetry) for as long as this connection lives; Disconnect stops it.
func (a *App) fetchGeo(c *connection) {
	retryGeo(c.ctx, a.opt.GeoRetry, func() (bool, error) {
		if !a.isCurrent(c) {
			return true, nil
		}
		return a.fetchGeoOnce(c)
	}, func(n int, wait time.Duration, err error) {
		a.logf("geo", "базы не скачались (попытка %d): %v; повтор через %s", n, err, roundDur(wait))
	})
}

// retryGeo calls try until it reports done or ctx ends. After the k-th failure it waits
// delays[k] (the last delay repeats). It returns the number of tries made.
func retryGeo(ctx context.Context, delays []time.Duration, try func() (done bool, err error), onFail func(n int, wait time.Duration, err error)) int {
	if len(delays) == 0 {
		delays = defaultGeoRetry
	}
	for n := 1; ; n++ {
		if ctx.Err() != nil {
			return n - 1
		}
		done, err := try()
		if done || ctx.Err() != nil {
			return n
		}
		wait := delays[min(n-1, len(delays)-1)]
		if onFail != nil {
			onFail(n, wait, err)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return n
		case <-t.C:
		}
	}
}

// defaultGeoRetry: quick retries first (a fresh tunnel may still be settling), then at
// most every 10 minutes so a long blocked download does not eat the subscription limit.
var defaultGeoRetry = []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute}

func roundDur(d time.Duration) string {
	switch {
	case d >= time.Minute && d%time.Minute == 0:
		return fmt.Sprintf("%d мин", int(d/time.Minute))
	case d >= time.Second:
		return fmt.Sprintf("%d с", int(d.Round(time.Second)/time.Second))
	}
	return d.String()
}

// fetchGeoOnce makes one download attempt. done=true also covers "nothing to do" cases
// (no addresses in the profile, databases already there).
func (a *App) fetchGeoOnce(c *connection) (bool, error) {
	profile := a.profileFor(a.GetSettings().ProfileID)
	dir := a.geoDir(profile)
	if geoReady(dir) {
		c.mu.Lock()
		ready := c.geoReady
		c.mu.Unlock()
		if !ready {
			a.applyGeo(c)
		}
		return true, nil
	}
	urls, err := a.opt.Deps.GeoURLs(profile)
	if err != nil || urls.GeoIP == "" || urls.GeoSite == "" {
		a.logf("geo", "у профиля нет адресов баз: %v", err)
		return true, nil
	}
	hc := a.tunnelClient(c)
	var x *core.Xray
	if xx, ok := a.opt.Core.(*core.Xray); ok {
		x = xx
	}
	err = core.DownloadGeo(c.ctx, hc, dir, urls.GeoIP, urls.GeoSite, func(testDir string) error {
		if x == nil {
			return nil
		}
		c.mu.Lock()
		srv := c.server
		c.mu.Unlock()
		in := BuildInput{Server: srv, Settings: a.GetSettings(), Profile: profile, SocksPort: c.socksPort, HTTPPort: c.httpPort, User: c.user, Pass: c.pass, APIPort: c.apiPort, GeoDir: testDir}
		cfg, err := a.opt.Deps.Build(in)
		if err != nil {
			return err
		}
		return (&core.Xray{Dir: x.Dir, AssetDir: testDir}).Test(c.ctx, cfg)
	})
	if err != nil {
		return false, err
	}
	a.logf("geo", "базы маршрутизации для профиля «%s» скачаны", nameOr(profile.Name, "встроенный"))
	a.applyGeo(c)
	return true, nil
}

// geoNotice is shown while downloaded databases wait for a pause in traffic.
const geoNotice = "Геобазы загружены: применю, когда трафик на несколько секунд стихнет"

// applyGeo restarts the core with the databases, but not in the middle of someone's
// browsing: on a real PC the restart (new adapter, every connection reset) came one second
// after "connected". It waits until traffic stays below quietBytes a second for GeoQuiet.
// If the connection ends first, the next one starts with the databases anyway.
func (a *App) applyGeo(c *connection) {
	if a.opt.GeoQuiet > 0 {
		a.setStatus(func(s *model.Status) { s.Notice = geoNotice })
		if !a.waitQuiet(c, a.opt.GeoQuiet) {
			return
		}
	}
	t0 := time.Now()
	if err := a.restartSame(c, "Применяю профиль маршрутизации"); err != nil {
		a.logf("geo", "профиль с базами не применился: %v", err)
		return
	}
	if a.isCurrent(c) {
		a.logf("geo", "профиль маршрутизации с базами применён за %d мс", time.Since(t0).Milliseconds())
	}
}

// quietBytes: up+down per second under which traffic counts as a pause.
const quietBytes = 8 << 10

// waitQuiet waits until up+down stays under quietBytes per second for d. false: the
// connection ended.
func (a *App) waitQuiet(c *connection, d time.Duration) bool {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	since := time.Now()
	for {
		select {
		case <-c.ctx.Done():
			return false
		case <-t.C:
		}
		if !a.isCurrent(c) {
			return false
		}
		s := a.GetStatus()
		if s.Up+s.Down >= quietBytes || s.State != model.StateOn {
			since = time.Now()
			continue
		}
		if time.Since(since) >= d {
			return true
		}
	}
}

// tunnelClient sends HTTP through our own SOCKS inbound (with its password).
func (a *App) tunnelClient(c *connection) *http.Client {
	var auth *proxy.Auth
	if c.user != "" {
		auth = &proxy.Auth{User: c.user, Password: c.pass}
	}
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", c.socksPort), auth, &net.Dialer{Timeout: 10 * time.Second})
	if err != nil {
		return a.opt.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{DialContext: d.(proxy.ContextDialer).DialContext, ForceAttemptHTTP2: true}}
}

// httpClient is the tunnel when connected, else the plain client.
func (a *App) httpClient() *http.Client {
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c != nil {
		return a.tunnelClient(c)
	}
	return a.opt.HTTPClient
}

// restartSame restarts the core on the same server (new geo, new settings, after a crash).
func (a *App) restartSame(c *connection, why string) error {
	a.connectMu.Lock()
	defer a.connectMu.Unlock()
	if !a.isCurrent(c) {
		return nil
	}
	c.mu.Lock()
	srv := c.server
	c.mu.Unlock()
	return a.switchTo(c, srv, why)
}

func (a *App) isCurrent(c *connection) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.conn == c && c.ctx.Err() == nil
}

// switchTo replaces the running core with one for server. With the kill switch on, the
// network stays closed for the gap. Must hold connectMu.
func (a *App) switchTo(c *connection, server model.Server, why string) error {
	return a.switchToCtx(c.ctx, c, server, why)
}

// switchToCtx is switchTo for one attempt: ctx (the click's) also cancels a luch-core
// apply still waiting for its answer, so a newer click or «Отключить» does not wait for it.
func (a *App) switchToCtx(ctx context.Context, c *connection, server model.Server, why string) error {
	a.mu.Lock()
	ks := a.st.Settings.KillSwitch
	a.mu.Unlock()
	a.step(model.StateSwitching, StepCore, why)
	t0 := time.Now()
	if ks {
		a.block(c)
	}
	c.mu.Lock()
	c.switchN++
	wasDead := c.dead
	c.dead = false
	c.mu.Unlock()
	hot, err := false, error(nil)
	if wasDead {
		// The core stopped passing traffic: a fresh process, not an apply into it.
		a.logf("app", "ядро не пропускало трафик: запускаю новый процесс, не меняю на месте")
	} else {
		hot, err = a.applyHot(ctx, c, server)
	}
	if hot && err != nil {
		a.resolve.forget(a.dialHosts(server)...)
		return err
	}
	if !hot {
		c.mu.Lock()
		old, st, oldSB := c.inst, c.stats, c.sb
		c.inst, c.stats, c.sb = nil, nil, nil
		c.mu.Unlock()
		if st != nil {
			st.Close()
		}
		if old != nil {
			_ = old.Stop()
		}
		if oldSB != nil {
			_ = oldSB.inst.Stop()
		}
		if err := a.startOn(c, server); err != nil {
			a.resolve.forget(a.dialHosts(server)...)
			return err
		}
	}
	if c.mode == "tun" {
		// As in Connect: not "on", and with the kill switch the network not opened, before
		// traffic really goes through the new adapter. Our filters let the TUN's own
		// addresses through, so this check works while the switch is closed.
		a.step(model.StateSwitching, StepCheck, "Проверяю, что трафик программ идёт через TUN")
		if err := a.checkTun(c.ctx, c); err != nil {
			c.mu.Lock()
			inst, st, sb := c.inst, c.stats, c.sb
			c.inst, c.stats, c.sb = nil, nil, nil
			c.mu.Unlock()
			if st != nil {
				st.Close()
			}
			if inst != nil {
				_ = inst.Stop()
			}
			if sb != nil {
				_ = sb.inst.Stop()
			}
			a.resolve.forget(a.dialHosts(server)...)
			if cd := (errCoreDied{}); errors.As(err, &cd) {
				return fmt.Errorf("TUN после перезапуска ядра: %w", cd)
			}
			return fmt.Errorf("TUN после перезапуска ядра не пропустил трафик за %d с: %w", int(a.opt.TunCheckTimeout.Seconds()), err)
		}
	}
	a.unblock(c)
	a.setStatus(func(s *model.Status) {
		s.State = model.StateOn
		s.ServerID = server.ID
		s.Step = ""
		s.Error = ""
	})
	a.mu.Lock()
	a.st.LastServerID = server.ID
	a.saveLocked()
	a.mu.Unlock()
	how := "новый процесс ядра"
	if hot {
		how = "на месте, без нового процесса и адаптера"
	}
	a.logf("app", "снова подключено через %s (%s) за %d мс (%s): %s", nameOr(server.Name, "сервер"), prober.Family(server), time.Since(t0).Milliseconds(), how, why)
	if !hot {
		go a.watch(c) // the watch of the same luch-core process is still running
	}
	return nil
}

func (a *App) block(c *connection) {
	if c.elev != nil {
		if err := c.elev.Guard().Block(); err != nil {
			a.logf("app", "kill switch: не удалось закрыть сеть: %v", err)
			return
		}
	}
	// Proxy mode: the system proxy keeps pointing at our (now silent) port, which blocks
	// programs that follow it. Programs that ignore the system proxy are not covered.
	a.setStatus(func(s *model.Status) { s.NetBlocked = true })
}

func (a *App) unblock(c *connection) {
	// A TUN session with the kill switch keeps our filters closed (never opened in
	// between, so no gap); everything else opens.
	if !a.sessionGuard(c) && c.elev != nil {
		_ = c.elev.Guard().Unblock()
	}
	a.setStatus(func(s *model.Status) { s.NetBlocked = false })
}

// sessionGuard: with the kill switch on in TUN, our own filters (internal/tun) hold the
// network closed for the whole session, for every core: they let xray.exe, sing-box.exe,
// the TUN's own addresses, loopback, DHCP and the local network through, with ordinary
// (not hard) permits, so Windows Firewall rules still apply to traffic through the TUN.
// Xray's own leak filter only keeps DNS inside the TUN. 0.3.3 asked Xray for "all"
// instead: its permit for traffic through the TUN did not match when Windows authorized a
// flow again, and TCP downloads were aborted (windows-check tunreauth); a hard permit for
// the TUN's addresses (43451b1) fixed that but overrode the person's per-app firewall
// rules. Reports whether it holds them closed.
func (a *App) sessionGuard(c *connection) bool {
	if c.elev == nil {
		return false
	}
	a.mu.Lock()
	ks := a.st.Settings.KillSwitch
	a.mu.Unlock()
	if !ks || c.mode != "tun" {
		return false
	}
	if err := c.elev.Guard().Block(); err != nil {
		a.logf("app", "kill switch: не удалось закрыть сеть вне туннеля: %v", err)
		return false
	}
	return true
}

// watch reacts to the core exiting on its own.
func (a *App) watch(c *connection) {
	c.mu.Lock()
	inst := c.inst
	c.mu.Unlock()
	if inst == nil {
		return
	}
	select {
	case <-c.ctx.Done():
		return
	case <-inst.Done():
	}
	c.mu.Lock()
	still := c.inst == inst
	c.mu.Unlock()
	if !still || !a.isCurrent(c) {
		return // stopped on purpose (switch or disconnect)
	}
	err := inst.Err()
	a.logf("app", "ядро упало: %v", err)
	a.mu.Lock()
	ks := a.st.Settings.KillSwitch
	a.mu.Unlock()
	if ks {
		a.block(c)
	} else if c.sysOn() {
		// Without the kill switch the network must work while we reconnect.
		_ = a.opt.SysProxy.Restore()
		c.setSys(false)
	}
	a.setStatus(func(s *model.Status) {
		s.State = model.StateSwitching
		s.Step = StepCore
		s.Error = "Ядро остановилось, перезапускаю"
	})
	go a.recover(c)
}

func (a *App) recover(c *connection) {
	for attempt := 1; attempt <= 3; attempt++ {
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(time.Duration(attempt) * time.Second):
		}
		a.connectMu.Lock()
		if !a.isCurrent(c) {
			a.connectMu.Unlock()
			return
		}
		c.mu.Lock()
		srv := c.server
		c.mu.Unlock()
		if attempt == 3 && c.auto.Load() {
			if s, err := a.pickServer(c.ctx, nil, srv.ID); err == nil {
				srv = s
			}
		}
		err := a.switchTo(c, srv, fmt.Sprintf("Перезапуск ядра, попытка %d", attempt))
		if err == nil && c.mode == "proxy" && !c.sysOn() {
			if e := a.opt.SysProxy.Set(sysproxy.Config{HTTP: fmt.Sprintf("127.0.0.1:%d", c.httpPort), Bypass: sysproxy.DefaultBypass}); e == nil {
				c.setSys(true)
			}
		}
		a.connectMu.Unlock()
		if err == nil {
			return
		}
		a.logf("app", "перезапуск не удался: %v", err)
	}
	a.setStatus(func(s *model.Status) {
		s.State = model.StateError
		s.Step = StepCore
		s.Error = "Ядро не удаётся перезапустить. Подробности в журнале; «Отключить» вернёт обычный интернет."
	})
}

// monitor watches the active server: traffic counters every tick decide whether and how
// often to spend a light real-traffic probe (monitorPolicy), and a bad result, confirmed
// once, moves to another server (auto) or to fragmentation (Fragment "auto").
func (a *App) monitor(c *connection) {
	t := time.NewTicker(a.opt.MonitorTick)
	defer t.Stop()
	pol := newMonitorPolicy(a.opt.Monitor, a.opt.MonitorActive, time.Now())
	light := a.opt.Probe.Light()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
		}
		st := a.GetStatus()
		due, why := pol.observe(time.Now(), st.UpTotal, st.DownTotal)
		if !due {
			continue
		}
		c.mu.Lock()
		srv, frag := c.server, c.fragment
		c.mu.Unlock()
		a.logf("app", "проверка текущего сервера: %s", why)
		p := a.probeWith(c.ctx, light, []model.Server{srv})[0]
		if c.ctx.Err() != nil {
			return
		}
		if (prober.Usable(p.State) || p.State == model.ProbeUnknown) && !(p.Fragment && !frag) {
			if prober.Usable(p.State) && a.revived(c, srv) {
				continue
			}
			if a.GetStatus().Error != "" && a.GetStatus().State == model.StateOn {
				a.setStatus(func(s *model.Status) { s.Error = ""; s.Step = "" })
			}
			continue
		}
		if prober.Usable(p.State) && p.Fragment && !frag {
			// Plain freezes, fragmented works: keep the server, turn fragmentation on.
			a.logf("app", "сервер %s: %s", nameOr(srv.Name, "текущий"), p.Reason)
			if err := a.restartSame(c, "Включаю фрагментацию TLS для этого сервера"); err != nil {
				a.logf("app", "перезапуск с фрагментацией: %v", err)
			}
			continue
		}
		// Confirm once: a single bad probe can be a hiccup.
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(a.opt.Recheck):
		}
		p = a.probeWith(c.ctx, light, []model.Server{srv})[0]
		if c.ctx.Err() != nil || prober.Usable(p.State) || p.State == model.ProbeUnknown {
			continue
		}
		a.logf("app", "сервер %s: %s — %s", nameOr(srv.Name, "текущий"), p.State, p.Reason)
		if h := a.coreHealth(c); h != "" {
			a.logf("app", "luch-core: %s", h) // which stage the flows through it failed at
		}
		if !c.auto.Load() {
			// A server picked by hand is never replaced: reconnect to it once, then say so.
			if !c.isDead() {
				a.reviveOrDie(c, srv, p, "Выбранный сервер не пропускает трафик: "+p.Reason+". Включите «Авто», чтобы клиент сам переключался, или «Отключить», чтобы вернуть обычный интернет.")
			}
			pol.probed(time.Now())
			continue
		}
		c.mu.Lock()
		wait := c.dead && time.Since(c.deadPick) < a.deadRetry()
		c.mu.Unlock()
		if wait {
			continue // already searched a moment ago and found nothing
		}
		a.autoSwitch(c, srv, p)
		pol.probed(time.Now())
	}
}

// autoSwitch moves to the best other server, preferring another transport family.
func (a *App) autoSwitch(c *connection, from model.Server, why model.Probe) {
	a.connectMu.Lock()
	defer a.connectMu.Unlock()
	if !a.isCurrent(c) {
		return
	}
	a.mu.Lock()
	ks := a.st.Settings.KillSwitch
	a.mu.Unlock()
	msg := fmt.Sprintf("%s: %s. Ищу сервер с другим транспортом.", nameOr(from.Name, "Сервер"), why.Reason)
	a.step(model.StateSwitching, StepCheck, msg)
	a.setStatus(func(s *model.Status) { s.Error = msg })
	if ks {
		a.block(c)
	}
	avoid := map[string]bool{prober.Family(from): true}
	next, err := a.pickServer(c.ctx, avoid, from.ID)
	c.mu.Lock()
	c.deadPick = time.Now()
	c.mu.Unlock()
	if err != nil {
		a.logf("app", "замены нет: %v", err)
		a.unblockIfAllowed(c, ks)
		if c.isDead() {
			a.markDead(c, "Сервер не пропускает трафик, замены нет: "+err.Error())
			return
		}
		a.connectMu.Unlock()
		a.reviveOrDie(c, from, why, "Сервер не пропускает трафик, замены нет: "+err.Error())
		a.connectMu.Lock()
		return
	}
	if err := a.switchTo(c, next, fmt.Sprintf("Переключаюсь на %s (%s)", nameOr(next.Name, next.Address), prober.Family(next))); err != nil {
		a.logf("app", "переключение не удалось: %v", err)
		a.setStatus(func(s *model.Status) { s.State = model.StateError; s.Step = StepCore; s.Error = err.Error() })
		return
	}
	a.logf("app", "переключился с %s на %s", nameOr(from.Name, "сервера"), nameOr(next.Name, "другой"))
}

// reviveOrDie reconnects to the same server once (a fresh QUIC/TCP session often gets
// through where the old one froze) and checks it with real traffic. If it is still dead, the
// status becomes an error with msg: the screen must not say "connected" over dead traffic.
// Must not hold connectMu.
func (a *App) reviveOrDie(c *connection, srv model.Server, why model.Probe, msg string) {
	a.logf("app", "переподключаюсь к %s заново", nameOr(srv.Name, "серверу"))
	if err := a.restartSame(c, "Переподключаюсь к тому же серверу"); err != nil {
		a.logf("app", "переподключение не удалось: %v", err)
		a.markDead(c, msg)
		return
	}
	if !a.isCurrent(c) {
		return
	}
	// Not "on" until real traffic says so.
	a.step(model.StateSwitching, StepCheck, "Проверяю сервер после переподключения")
	p := a.probeWith(c.ctx, a.opt.Probe.Light(), []model.Server{srv})[0]
	if c.ctx.Err() != nil {
		return
	}
	if prober.Usable(p.State) {
		a.logf("app", "после переподключения %s снова пропускает трафик", nameOr(srv.Name, "сервер"))
		a.setStatus(func(s *model.Status) { s.State = model.StateOn; s.Step = ""; s.Error = "" })
		return
	}
	a.logf("app", "после переподключения %s: %s — %s (до этого: %s)", nameOr(srv.Name, "сервер"), p.State, p.Reason, why.Reason)
	a.markDead(c, msg)
}

// markDead keeps the core and the monitor running but shows the failure.
func (a *App) markDead(c *connection, msg string) {
	if !a.isCurrent(c) {
		return
	}
	c.mu.Lock()
	first := !c.dead
	c.dead = true
	c.mu.Unlock()
	if first {
		a.logf("app", "трафик не идёт: %s", msg)
	}
	a.setStatus(func(s *model.Status) {
		s.State = model.StateError
		s.Step = StepCheck
		s.Error = msg
		s.Up, s.Down = 0, 0
	})
}

// revived turns a dead connection back to "on" when its server passes traffic again.
func (a *App) revived(c *connection, srv model.Server) bool {
	c.mu.Lock()
	was := c.dead
	c.dead = false
	c.mu.Unlock()
	if !was || !a.isCurrent(c) {
		return false
	}
	a.logf("app", "сервер %s снова пропускает трафик", nameOr(srv.Name, "текущий"))
	a.setStatus(func(s *model.Status) {
		s.State = model.StateOn
		s.ServerID = srv.ID
		s.Step = ""
		s.Error = ""
	})
	return true
}

func (a *App) deadRetry() time.Duration {
	if a.opt.DeadRetry > 0 {
		return a.opt.DeadRetry
	}
	return 2 * time.Minute
}

func (a *App) unblockIfAllowed(c *connection, ks bool) {
	// The old core still runs; the network can open again.
	a.unblock(c)
}

// statsLoop turns Xray counters into speeds once a second.
func (a *App) statsLoop(c *connection) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var lastUp, lastDown int64
	var lastInst core.Instance
	var baseUp, baseDown int64
	flushN := 0
	quiet := false
	st0 := a.GetStatus()
	baseUp, baseDown = st0.UpTotal, st0.DownTotal
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
		}
		c.mu.Lock()
		stats, inst := c.stats, c.inst
		c.mu.Unlock()
		if stats == nil {
			continue
		}
		up, down, err := stats.Traffic(c.ctx)
		if err != nil {
			continue
		}
		if inst != lastInst {
			// New core process: counters restart from zero.
			s := a.GetStatus()
			baseUp, baseDown = s.UpTotal, s.DownTotal
			lastUp, lastDown, lastInst = 0, 0, inst
		}
		du, dd := up-lastUp, down-lastDown
		if du < 0 {
			du = 0
		}
		if dd < 0 {
			dd = 0
		}
		lastUp, lastDown = up, down
		idle := du == 0 && dd == 0
		if idle && quiet {
			// Nothing moved and the speeds already read zero: no event, no re-render.
			continue
		}
		quiet = idle
		if a.usage != nil && (du > 0 || dd > 0) {
			a.usage.Add(du, dd, time.Now())
		}
		if flushN++; flushN%60 == 0 && a.usage != nil {
			_ = a.usage.Flush()
		}
		a.setStatus(func(s *model.Status) {
			s.Up, s.Down = du, dd
			s.UpTotal, s.DownTotal = baseUp+up, baseDown+down
		})
	}
}

func readLimited(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > n {
		return nil, errors.New("слишком большой ответ")
	}
	return b, nil
}

// preTun is the elevated session preCloseForTun opened (and closed) before the previous
// connection went; done=false: none was opened, the TUN path opens its own.
type preTun struct {
	done bool
	elev tun.Elevated
	err  error
}

// preCloseForTun: proxy -> TUN with the kill switch on. In proxy mode only the system
// proxy (at the old core's port) holds programs that follow it; programs that ignore it are
// not held. So the new TUN session's own filters close the network before the proxy-mode
// connection goes, not after it (windows-check kspaths saw a TCP and a UDP packet leave in
// that gap). The server's address is looked up first, while the network is still open for
// Luch itself. Must hold connectMu.
func (a *App) preCloseForTun(ctx context.Context, serverID string) preTun {
	a.mu.Lock()
	old := a.conn
	mode, ks := a.st.Settings.Mode, a.st.Settings.KillSwitch
	a.mu.Unlock()
	if old == nil || old.mode != "proxy" || mode != "tun" || !ks {
		return preTun{}
	}
	a.warmServers(ctx, serverID)
	tn := a.chooseTun()
	elev, err := a.opt.OpenElevated(ctx, tun.Options{Apps: a.coreApps(), TunName: tunName(), TunLocal: tn.prefixes()})
	if err != nil {
		return preTun{done: true, err: err}
	}
	if err := elev.Guard().Block(); err != nil {
		_ = elev.Close()
		return preTun{done: true, err: fmt.Errorf("kill switch: не удалось закрыть сеть вне туннеля: %w", err)}
	}
	a.logf("app", "kill switch: фильтры TUN закрыли сеть до отключения режима прокси")
	return preTun{done: true, elev: elev}
}
