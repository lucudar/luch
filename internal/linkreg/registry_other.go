//go:build !windows

package linkreg

// Register is a no-op on non-Windows systems.
func Register(exe string, schemes []string) (registered, skipped []string, err error) {
	return nil, append([]string(nil), schemes...), nil
}
func Unregister(exe string, schemes []string) error { return nil }
func Owner(scheme string) string                    { return "" }
