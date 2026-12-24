//go:build linux

package core

import (
	"os/exec"
	"syscall"
)

// setChildAttrs makes the kernel kill the core if we die, so no orphan keeps routes or ports.
func setChildAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
