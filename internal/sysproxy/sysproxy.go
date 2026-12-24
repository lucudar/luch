// Package sysproxy sets and restores the system proxy.
//
// On Windows it is the per-user WinINet setting (HKCU ... Internet Settings) that browsers
// and most programs follow. Windows has no place for a proxy password, so the HTTP inbound
// used here cannot be password protected: any local program can use it while connected.
// That limit is shown to the person in the UI.
//
// Before changing anything the previous values are written to a file in the state folder,
// so after a crash the next start (Recover) puts them back.
package sysproxy

import "errors"

// Config is what to point the system at.
type Config struct {
	HTTP   string   // "127.0.0.1:port" of the HTTP inbound
	Socks  string   // "127.0.0.1:port" of the SOCKS inbound (may be empty)
	Bypass []string // hosts that skip the proxy; "<local>" is always added on Windows
}

// ErrUnsupported means this OS has no system proxy we can set.
var ErrUnsupported = errors.New("системный прокси на этой системе не поддерживается")

// Manager remembers the previous settings in StateDir.
type Manager struct {
	StateDir string
}

// New returns a manager keeping its backup file in stateDir.
func New(stateDir string) *Manager { return &Manager{StateDir: stateDir} }

// DefaultBypass keeps local addresses off the proxy.
var DefaultBypass = []string{"localhost", "127.*", "10.*", "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.20.*", "172.21.*", "172.22.*", "172.23.*", "172.24.*", "172.25.*", "172.26.*", "172.27.*", "172.28.*", "172.29.*", "172.30.*", "172.31.*", "192.168.*"}
