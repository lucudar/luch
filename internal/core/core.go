// Package core runs a proxy core (Xray-core) as a separate process.
//
// The Core interface leaves room for a second core (sing-box, mihomo): the rest of the
// client only needs to test a config, start it and read traffic counters.
package core

import (
	"context"
	"errors"
)

// LogFunc receives one line of core output. It must not block.
type LogFunc func(line string)

// Instance is a running core process.
type Instance interface {
	// Done is closed when the process has exited.
	Done() <-chan struct{}
	// Err is the exit error once Done is closed (nil for a clean exit after Stop).
	Err() error
	// Stop asks the process to exit and waits for it.
	Stop() error
}

// Runner starts a core with a config. LocalRunner runs it as our child; on Windows the
// TUN mode uses a runner that asks the elevated helper (internal/tun) to start it.
type Runner interface {
	Start(ctx context.Context, config []byte, logf LogFunc) (Instance, error)
}

// Core is one proxy engine installed on disk.
type Core interface {
	Name() string
	// Version returns the installed version, e.g. "26.12.22", or an error if not installed.
	Version(ctx context.Context) (string, error)
	// Test validates a config without running it (xray run -test).
	Test(ctx context.Context, config []byte) error
	// Runner runs the core as a child of this process.
	Runner() Runner
}

// ErrNotInstalled means the core binary is missing.
var ErrNotInstalled = errors.New("ядро не установлено")
