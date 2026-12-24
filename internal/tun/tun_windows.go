//go:build windows

package tun

import (
	"context"

	"golang.org/x/sys/windows"
)

// IsElevated reports whether this process runs as administrator.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func open(ctx context.Context, o Options) (Elevated, error) {
	if !IsElevated() {
		return nil, ErrNeedAdmin
	}
	g, err := newWFPGuard(o.Apps, o.TunName, o.TunLocal, o.PermitTunAll)
	if err != nil {
		return nil, err
	}
	return &session{guard: g}, nil
}

type session struct{ guard *wfpGuard }

func (s *session) Guard() Guard { return s.guard }
func (s *session) Close() error { return s.guard.close() }
