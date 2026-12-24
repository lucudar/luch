//go:build windows

package linkreg

import (
	"golang.org/x/sys/windows/registry"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegistry(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "Luch.exe")
	foreign := filepath.Join(t.TempDir(), "Other.exe")
	schemes := []string{"luch-test-owned", "luch-test-foreign"}
	defer removeTree(classes + schemes[0])
	defer removeTree(classes + schemes[1])
	if e := write(classes+schemes[1]+`\shell\open\command`, "", `"`+foreign+`" "%1"`); e != nil {
		t.Fatal(e)
	}
	reg, skip, e := Register(exe, schemes)
	if e != nil || len(reg) != 1 || len(skip) != 1 {
		t.Fatal(reg, skip, e)
	}
	if !same(Owner(schemes[0]), exe) || !same(Owner(schemes[1]), foreign) {
		t.Fatal("owners")
	}
	if got := command(schemes[0]); got != `"`+exe+`" --open "%1"` {
		t.Fatal(got)
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, classes+schemes[0], registry.QUERY_VALUE)
	if e != nil {
		t.Fatal(e)
	}
	v, _, e := k.GetStringValue("URL Protocol")
	k.Close()
	if e != nil || v != "" {
		t.Fatal(e, v)
	}
	reg, skip, e = Register(strings.ToUpper(exe), schemes[:1])
	if e != nil || len(reg) != 1 || len(skip) != 0 {
		t.Fatal("idempotence", reg, skip, e)
	}
	if e = Unregister(exe, schemes); e != nil {
		t.Fatal(e)
	}
	if Owner(schemes[0]) != "" || !same(Owner(schemes[1]), foreign) {
		t.Fatal("removed foreign")
	}
	for _, bad := range []string{`bad\key`, "", "a b"} {
		if _, _, e = Register(exe, []string{bad}); e == nil {
			t.Fatal(bad)
		}
	}
	if _, _, e = Register("relative.exe", schemes); e == nil {
		t.Fatal("relative")
	}
	_ = os.Remove(exe)
}

// This subtest runs against Wine's disposable HKLM; an ordinary non-admin Windows
// account may skip it when the machine key cannot be created.
func TestMachineRegistrationPreserved(t *testing.T) {
	scheme := "luch-test-machine"
	path := classes + scheme
	foreign := filepath.Join(t.TempDir(), "Foreign.exe")
	k, _, e := registry.CreateKey(registry.LOCAL_MACHINE, path+`\shell\open\command`, registry.SET_VALUE)
	if e != nil {
		t.Skipf("Нет прав на тестовый HKLM: %v", e)
	}
	defer func() {
		for _, suffix := range []string{`\shell\open\command`, `\shell\open`, `\shell`, ""} {
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, path+suffix)
		}
	}()
	if e = k.SetStringValue("", `"`+foreign+`" "%1"`); e != nil {
		k.Close()
		t.Fatal(e)
	}
	k.Close()
	exe := filepath.Join(t.TempDir(), "Ours.exe")
	reg, skip, e := Register(exe, []string{scheme})
	if e != nil || len(reg) != 0 || len(skip) != 1 {
		t.Fatal(reg, skip, e)
	}
	if !same(Owner(scheme), foreign) {
		t.Fatal(Owner(scheme))
	}
	if e = Unregister(exe, []string{scheme}); e != nil {
		t.Fatal(e)
	}
	if !same(Owner(scheme), foreign) {
		t.Fatal("foreign HKLM removed")
	}
}
