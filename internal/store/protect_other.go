//go:build !windows

package store

// DefaultProtector: outside Windows the file is plain JSON readable only by the user (0600).
func DefaultProtector() Protector { return plain{} }
