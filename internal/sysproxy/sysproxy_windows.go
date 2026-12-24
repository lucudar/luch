//go:build windows

package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const settingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var proxyMu sync.Mutex
var proxyValues = []string{"ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"}

type savedValue struct {
	Present bool
	Type    uint32
	Data    []byte
}
type backup struct {
	Version  int
	Values   map[string]savedValue
	Expected string
}

func Supported() bool                 { return true }
func (m *Manager) backupPath() string { return filepath.Join(m.StateDir, "sysproxy-backup.json") }
func (m *Manager) readBackup() (backup, error) {
	var b backup
	data, e := os.ReadFile(m.backupPath())
	if e != nil {
		return b, e
	}
	e = json.Unmarshal(data, &b)
	if e == nil && (b.Version != 1 || len(b.Values) != len(proxyValues)) {
		e = errors.New("invalid proxy backup")
	}
	for _, n := range proxyValues {
		if _, ok := b.Values[n]; !ok && e == nil {
			e = errors.New("incomplete proxy backup")
		}
	}
	return b, e
}
func (m *Manager) saveBackup(b backup) error {
	if e := os.MkdirAll(m.StateDir, 0700); e != nil {
		return e
	}
	data, e := json.Marshal(b)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(m.StateDir, ".sysproxy-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(name, m.backupPath())
}
func notifyProxy() error {
	p := windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")
	for _, opt := range []uintptr{39, 37} {
		r, _, e := p.Call(0, opt, 0, 0)
		if r == 0 {
			if e == syscall.Errno(0) {
				e = errors.New("InternetSetOptionW failed")
			}
			return e
		}
	}
	return nil
}
func (m *Manager) Set(c Config) error {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	host, port, e := net.SplitHostPort(c.HTTP)
	if e != nil {
		return fmt.Errorf("HTTP proxy: %w", e)
	}
	p, e := strconv.Atoi(port)
	if host != "127.0.0.1" || e != nil || p < 1 || p > 65535 {
		return errors.New("HTTP proxy must be 127.0.0.1:port")
	}
	expected := "http=" + c.HTTP + ";https=" + c.HTTP
	k, e := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer k.Close()
	b, e := m.readBackup()
	if errors.Is(e, os.ErrNotExist) {
		b = backup{Version: 1, Values: map[string]savedValue{}}
		for _, n := range proxyValues {
			size, typ, err := k.GetValue(n, nil)
			if errors.Is(err, registry.ErrNotExist) {
				b.Values[n] = savedValue{}
				continue
			}
			if err != nil {
				return err
			}
			data := make([]byte, size)
			_, typ, err = k.GetValue(n, data)
			if err != nil {
				return err
			}
			b.Values[n] = savedValue{true, typ, data}
		}
	} else if e != nil {
		return e
	}
	b.Expected = expected
	if e = m.saveBackup(b); e != nil {
		return e
	}
	bypass := append([]string{"<local>"}, DefaultBypass...)
	bypass = append(bypass, c.Bypass...)
	for _, s := range bypass {
		if strings.ContainsAny(s, "\r\n\x00") {
			return errors.New("invalid proxy bypass")
		}
	}
	if e = k.SetStringValue("ProxyServer", expected); e == nil {
		e = k.SetStringValue("ProxyOverride", strings.Join(bypass, ";"))
	}
	if e == nil {
		e = k.DeleteValue("AutoConfigURL")
		if errors.Is(e, registry.ErrNotExist) {
			e = nil
		}
	}
	if e == nil {
		e = k.SetDWordValue("ProxyEnable", 1)
	}
	if e == nil {
		e = notifyProxy()
	}
	if e != nil {
		return errors.Join(e, m.restoreLocked())
	}
	setRunOnce()
	return nil
}

// A safety net for a crash or power loss while the proxy is on: Windows runs this once at
// the next logon and Luch puts the old proxy settings back even if nobody starts it.
const runOnceKey = `Software\Microsoft\Windows\CurrentVersion\RunOnce`
const runOnceName = "LuchRestoreProxy"

func setRunOnce() {
	exe, err := os.Executable()
	if err != nil || strings.HasSuffix(strings.ToLower(exe), ".test.exe") {
		return
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runOnceKey, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.SetStringValue(runOnceName, `"`+exe+`" --restore-proxy`)
}

func clearRunOnce() {
	k, err := registry.OpenKey(registry.CURRENT_USER, runOnceKey, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.DeleteValue(runOnceName)
}
func (m *Manager) restoreLocked() error {
	b, e := m.readBackup()
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer k.Close()
	var result error
	for _, n := range proxyValues {
		v := b.Values[n]
		var err error
		if !v.Present {
			err = k.DeleteValue(n)
			if errors.Is(err, registry.ErrNotExist) {
				err = nil
			}
		} else {
			name, _ := windows.UTF16PtrFromString(n)
			var ptr *byte
			if len(v.Data) > 0 {
				ptr = &v.Data[0]
			}
			r, _, _ := windows.NewLazySystemDLL("advapi32.dll").NewProc("RegSetValueExW").Call(uintptr(k), uintptr(unsafe.Pointer(name)), 0, uintptr(v.Type), uintptr(unsafe.Pointer(ptr)), uintptr(len(v.Data)))
			if r != 0 {
				err = syscall.Errno(r)
			}
		}
		result = errors.Join(result, err)
	}
	result = errors.Join(result, notifyProxy())
	if result != nil {
		return result
	}
	clearRunOnce()
	return os.Remove(m.backupPath())
}
func (m *Manager) Restore() error { proxyMu.Lock(); defer proxyMu.Unlock(); return m.restoreLocked() }
func (m *Manager) Recover() error { return m.Restore() }
func (m *Manager) Active() bool {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	b, e := m.readBackup()
	if e != nil || b.Expected == "" {
		return false
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, settingsKey, registry.QUERY_VALUE)
	if e != nil {
		return false
	}
	defer k.Close()
	enabled, _, e := k.GetIntegerValue("ProxyEnable")
	if e != nil || enabled != 1 {
		return false
	}
	s, _, e := k.GetStringValue("ProxyServer")
	return e == nil && s == b.Expected
}
