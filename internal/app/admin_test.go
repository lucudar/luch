package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"luch/internal/model"
	"luch/internal/store"
	"luch/internal/tun"
)

// RestartAsAdmin saves state before handing over and passes the server on; a refused UAC
// prompt comes back as the error and the app keeps working.
func TestRestartAsAdmin(t *testing.T) {
	dir := t.TempDir()
	var got []string
	refuse := errors.New("запрос прав администратора отклонён")
	fail := true
	a, err := New(Options{DataDir: filepath.Join(dir, "d"), IsAdmin: func() bool { return false },
		OpenElevated: func(context.Context, tun.Options) (tun.Elevated, error) { return nil, tun.ErrNeedAdmin },
		Relaunch: func(id string) error {
			got = append(got, id)
			if fail {
				return refuse
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)
	s := a.GetSettings()
	s.Mode = "tun"
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if err := a.Connect("x1"); err != nil {
		t.Fatal(err)
	}
	if st := a.GetStatus(); !st.NeedAdmin || st.State != model.StateOff {
		t.Fatalf("status %+v", st)
	}
	if err := a.RestartAsAdmin("x1"); !errors.Is(err, refuse) {
		t.Fatalf("refused prompt: %v", err)
	}
	fail = false
	if err := a.RestartAsAdmin("x1"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1] != "x1" {
		t.Fatalf("relaunch calls %v", got)
	}
	// The saved file already has the TUN mode for the elevated copy to read.
	st, err := store.Open(filepath.Join(dir, "d"))
	if err != nil {
		t.Fatal(err)
	}
	loaded, _ := st.Load()
	if loaded.Settings.Mode != "tun" {
		t.Fatalf("saved mode %q", loaded.Settings.Mode)
	}
	if a.IsAdmin() {
		t.Fatal("IsAdmin")
	}
	// Switching to proxy mode in settings drops the stale question from the home screen.
	s = a.GetSettings()
	s.Mode = "proxy"
	if err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if st := a.GetStatus(); st.NeedAdmin {
		t.Fatalf("needAdmin still set after switching to proxy: %+v", st)
	}
}

// ApplySettings failing (UAC refused for the scheduled task) keeps the old settings.
func TestApplySettingsErrorKeepsOld(t *testing.T) {
	a, err := New(Options{DataDir: t.TempDir(), ApplySettings: func(old, s model.Settings) error {
		if s.RunAsAdmin {
			return errors.New("планировщик заданий Windows (создание задачи): отказано в доступе")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	defer Shutdown(a)
	s := a.GetSettings()
	s.RunAsAdmin = true
	if err := a.SaveSettings(s); err == nil {
		t.Fatal("want the task error")
	}
	if a.GetSettings().RunAsAdmin {
		t.Fatal("setting saved despite the error")
	}
}
