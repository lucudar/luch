package app

import (
	"luch/internal/tun"
)

// heldGuard is the kill switch kept closed between connections: with the kill switch on,
// only «Отключить» (or exit, or turning the kill switch off) opens the network. When a
// connection ends any other way (a failed switch or connect, TUN <-> proxy), its closed
// filters, or the system proxy pointing at its stopped core, are held here until the next
// connection has closed the network its own way.
type heldGuard struct {
	elev tun.Elevated // our WFP filters, blocked
	sys  bool         // the system proxy still points at a stopped core's port
}

func (a *App) ksOn() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.st.Settings.KillSwitch
}

// hold keeps elev (closed) and/or the system proxy as the held kill switch.
func (a *App) hold(elev tun.Elevated, sys bool) {
	a.mu.Lock()
	var older tun.Elevated
	if elev != nil {
		if a.held.elev != nil && a.held.elev != elev {
			older = a.held.elev
		}
		a.held.elev = elev
	}
	a.held.sys = a.held.sys || sys
	a.mu.Unlock()
	if older != nil {
		_ = older.Close() // the newer filters are closed too: no gap
	}
	a.logf("app", "kill switch: сеть остаётся закрытой до «Отключить» или следующего подключения")
}

// heldNet reports whether a held kill switch keeps the network closed.
func (a *App) heldNet() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.held.elev != nil || a.held.sys
}

// releaseHeld lifts the held kill switch (why goes to the log); reports whether there was
// one. restoreSys=false: the system proxy now points at a new connection, leave it.
func (a *App) releaseHeld(why string, restoreSys bool) bool {
	a.mu.Lock()
	h := a.held
	a.held = heldGuard{}
	a.mu.Unlock()
	if h.elev == nil && !h.sys {
		return false
	}
	if h.elev != nil {
		_ = h.elev.Guard().Unblock()
		_ = h.elev.Close()
	}
	if h.sys && restoreSys {
		if err := a.opt.SysProxy.Restore(); err != nil {
			a.logf("app", "не удалось вернуть системный прокси: %v", err)
		}
	}
	a.logf("app", "kill switch прежнего подключения снят: %s", why)
	return true
}

func heldNote(held bool) string {
	if !held {
		return ""
	}
	return ". Kill switch держит сеть закрытой: «Отключить» вернёт обычный интернет"
}

// replaceLocked ends the running connection for a new one that cannot reuse it (another
// mode). With the kill switch on its closed filters / system proxy are held (teardown),
// otherwise everything opens as before. Must hold connectMu.
func (a *App) replaceLocked() {
	a.mu.Lock()
	c := a.conn
	a.conn = nil
	a.mu.Unlock()
	if c == nil {
		return
	}
	c.cancel()
	a.teardown(c, !a.ksOn())
	a.logf("app", "прежнее подключение остановлено для нового")
}
