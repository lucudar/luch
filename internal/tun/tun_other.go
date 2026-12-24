//go:build !windows

package tun

import (
	"context"
	"os"
)

// IsElevated: root on Unix.
func IsElevated() bool { return os.Geteuid() == 0 }

func open(ctx context.Context, o Options) (Elevated, error) {
	if !IsElevated() {
		return nil, ErrNeedAdmin
	}
	return &local{guard: &noGuard{}}, nil
}

type local struct{ guard Guard }

func (l *local) Guard() Guard { return l.guard }
func (l *local) Close() error { return l.guard.Unblock() }

// noGuard: no kill switch filters outside Windows yet; Blocked reports what was asked so the
// engine logic stays the same.
type noGuard struct{ on bool }

func (g *noGuard) Block() error   { g.on = true; return nil }
func (g *noGuard) Unblock() error { g.on = false; return nil }
func (g *noGuard) Blocked() bool  { return g.on }
