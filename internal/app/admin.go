package app

import (
	"errors"
	"path/filepath"
	"runtime"
)

// IsAdmin reports whether the app runs with administrator rights (TUN needs them).
func (a *App) IsAdmin() bool { return a.opt.IsAdmin() }

// RestartAsAdmin restarts Luch through UAC and continues connecting to serverID ("" = auto)
// in the new elevated copy. A refused prompt returns an error and this copy keeps running.
func (a *App) RestartAsAdmin(serverID string) error {
	if a.opt.IsAdmin() {
		return a.Connect(serverID)
	}
	if a.opt.Relaunch == nil {
		return errors.New("перезапуск с правами администратора здесь не поддерживается")
	}
	a.mu.Lock()
	st := cloneState(a.st)
	a.mu.Unlock()
	if err := a.store.Save(st); err != nil {
		a.logf("app", "сохранение перед перезапуском: %v", err)
	}
	a.logf("app", "перезапускаю Luch с правами администратора")
	if err := a.opt.Relaunch(serverID); err != nil {
		a.logf("app", "перезапуск от администратора: %v", err)
		return err
	}
	return nil
}

// coreApps are the core executables the kill switch lets through.
func (a *App) coreApps() []string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	// luch-core.exe is permitted whether or not it is used: one list for every engine.
	return []string{filepath.Join(a.opt.CoreDir, "xray"+ext), filepath.Join(a.opt.CoreDir, "sing-box"+ext), filepath.Join(a.opt.CoreDir, "luch-core"+ext)}
}
