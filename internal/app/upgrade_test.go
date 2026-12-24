package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/store"
)

// Update from 0.1.0: run this test binary from the Luch folder whose data\ was written by
// 0.1.0 (LUCH_UPGRADE_CHECK=1, see evidence-engine/upgrade-*.txt). It opens the data the
// way Luch.exe does (store.DataDir: the data folder next to the executable) and checks the
// subscription, servers and settings are there.
func TestUpgradeReadsOldData(t *testing.T) {
	if os.Getenv("LUCH_UPGRADE_CHECK") == "" {
		t.Skip("LUCH_UPGRADE_CHECK not set")
	}
	dir := store.DataDir()
	exe, _ := os.Executable()
	if want := filepath.Join(filepath.Dir(exe), "data"); dir != want {
		t.Fatalf("data dir %s, want %s", dir, want)
	}
	a, err := New(Options{DataDir: dir, SysProxy: noSys{}, NetworkID: func() string { return "n" }})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	subs := a.ListSubscriptions()
	servers := a.ListServers("")
	s := a.GetSettings()
	t.Logf("data: %s; subscriptions: %d; servers: %d; mode=%s killswitch=%v fragment=%s", dir, len(subs), len(servers), s.Mode, s.KillSwitch, s.Fragment)
	found := false
	for _, x := range subs {
		if strings.Contains(x.URL, "upgrade-check") {
			found = true
		}
	}
	if !found || len(servers) == 0 || !s.KillSwitch || s.Mode != "tun" {
		t.Fatalf("0.1.0 data not read: subs=%+v servers=%d settings=%+v", subs, len(servers), s)
	}
	for _, x := range servers {
		t.Logf("server %q country=%q", x.Name, x.Country)
	}
	Shutdown(a) // writes the file in the 0.2.0 format (adds labelKey)
}
