//go:build !windows

package sysproxy

// Set is not implemented outside Windows: programs use the SOCKS/HTTP port directly.
func (m *Manager) Set(c Config) error { return ErrUnsupported }

// Restore puts back what Set changed. Nothing to do here.
func (m *Manager) Restore() error { return nil }

// Recover restores settings left by a crash. Nothing to do here.
func (m *Manager) Recover() error { return nil }

// Active reports whether our proxy is currently set.
func (m *Manager) Active() bool { return false }

// Supported reports whether Set can work on this OS.
func Supported() bool { return false }
