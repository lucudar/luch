package app

import (
	"time"

	"golang.org/x/sys/unix"
)

// suspendedClock: time this computer has spent suspended since it booted (CLOCK_BOOTTIME
// counts suspend, CLOCK_MONOTONIC does not).
var suspendedClock = func() (time.Duration, bool) {
	var boot, mono unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil || unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono) != nil {
		return 0, false
	}
	return time.Duration(boot.Nano() - mono.Nano()), true
}
