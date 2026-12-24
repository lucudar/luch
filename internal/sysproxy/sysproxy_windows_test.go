//go:build windows

package sysproxy

import (
	"errors"
	"golang.org/x/sys/windows/registry"
	"os"
	"testing"
)

// These tests change HKCU's Internet Settings. Opt in only on a disposable Windows
// account or Wine prefix; never alter a developer's live proxy during normal go test.
func TestRegistryRoundTrip(t *testing.T) {
	if os.Getenv("LUCH_TEST_REGISTRY") != "1" {
		t.Skip("set LUCH_TEST_REGISTRY=1 in a disposable account/Wine prefix")
	}
	k, _, e := registry.CreateKey(registry.CURRENT_USER, settingsKey, registry.ALL_ACCESS)
	if e != nil {
		t.Fatal(e)
	}
	defer k.Close()
	original := backup{Version: 1, Values: map[string]savedValue{}}
	for _, n := range proxyValues {
		size, typ, err := k.GetValue(n, nil)
		if errors.Is(err, registry.ErrNotExist) {
			original.Values[n] = savedValue{}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, size)
		_, _, err = k.GetValue(n, b)
		if err != nil {
			t.Fatal(err)
		}
		original.Values[n] = savedValue{true, typ, b}
	}
	cleanup := New(t.TempDir())
	if e = cleanup.saveBackup(original); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := cleanup.Restore(); e != nil {
			t.Error(e)
		}
	}()
	if e = k.SetDWordValue("ProxyEnable", 0); e != nil {
		t.Fatal(e)
	}
	if e = k.SetStringValue("ProxyServer", "old.proxy:1234"); e != nil {
		t.Fatal(e)
	}
	_ = k.DeleteValue("ProxyOverride")
	if e = k.SetExpandStringValue("AutoConfigURL", `%TEMP%\proxy.pac`); e != nil {
		t.Fatal(e)
	}
	m := New(t.TempDir())
	if m.Active() {
		t.Fatal("active before set")
	}
	if e = m.Set(Config{HTTP: "127.0.0.1:32123", Socks: "127.0.0.1:32124", Bypass: []string{"example.test"}}); e != nil {
		t.Fatal(e)
	}
	if !m.Active() {
		t.Fatal("not active")
	}
	if _, _, e = k.GetStringValue("AutoConfigURL"); !errors.Is(e, registry.ErrNotExist) {
		t.Fatal("PAC not removed", e)
	}
	if s, _, _ := k.GetStringValue("ProxyServer"); s != "http=127.0.0.1:32123;https=127.0.0.1:32123" {
		t.Fatal(s)
	}
	if e = m.Set(Config{HTTP: "127.0.0.1:32125"}); e != nil {
		t.Fatal(e)
	}
	if !m.Active() {
		t.Fatal("not active after repeated set")
	}
	if e = New(m.StateDir).Recover(); e != nil {
		t.Fatal(e)
	}
	if m.Active() {
		t.Fatal("active after restore")
	}
	if s, _, _ := k.GetStringValue("ProxyServer"); s != "old.proxy:1234" {
		t.Fatal(s)
	}
	if n, _, _ := k.GetIntegerValue("ProxyEnable"); n != 0 {
		t.Fatal(n)
	}
	if s, typ, _ := k.GetStringValue("AutoConfigURL"); s != `%TEMP%\proxy.pac` || typ != registry.EXPAND_SZ {
		t.Fatal(s, typ)
	}
	if _, _, e = k.GetValue("ProxyOverride", nil); !errors.Is(e, registry.ErrNotExist) {
		t.Fatal("missing value not restored", e)
	}
	if _, e = os.Stat(m.backupPath()); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("backup left", e)
	}
	if e = m.Restore(); e != nil {
		t.Fatal("restore not idempotent", e)
	}
}
func TestRejectsNonLoopbackProxy(t *testing.T) {
	m := New(t.TempDir())
	for _, s := range []string{"example.test:80", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:80;https=x:2"} {
		if m.Set(Config{HTTP: s}) == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}
func TestCorruptBackup(t *testing.T) {
	m := New(t.TempDir())
	if e := os.WriteFile(m.backupPath(), []byte(`{"Version":1}`), 0600); e != nil {
		t.Fatal(e)
	}
	if m.Recover() == nil {
		t.Fatal("accepted incomplete backup")
	}
}
