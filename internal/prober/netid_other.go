//go:build !linux && !windows

package prober

func networkFingerprint() string { return "" }

// DefaultInterface is not known on this OS.
func DefaultInterface(exclude string) string { return "" }
