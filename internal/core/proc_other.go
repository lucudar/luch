//go:build !linux && !windows

package core

import "os/exec"

func setChildAttrs(cmd *exec.Cmd) {}
