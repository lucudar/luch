//go:build !windows

package core

import (
	"os/exec"
	"syscall"
)

func hideWindow(cmd *exec.Cmd) {}

func afterStart(cmd *exec.Cmd) error { return nil }

func terminate(cmd *exec.Cmd) { _ = cmd.Process.Signal(syscall.SIGTERM) }
