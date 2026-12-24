//go:build !windows

package app

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// netDiag: interfaces and routes on Linux (test bench).
func netDiag() string {
	var b strings.Builder
	for _, args := range [][]string{{"-brief", "addr"}, {"route"}, {"-6", "route"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, err := exec.CommandContext(ctx, "ip", args...).Output()
		cancel()
		if err != nil {
			continue
		}
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			b.WriteString("  " + l + "\n")
		}
	}
	return b.String()
}
