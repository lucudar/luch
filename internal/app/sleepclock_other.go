//go:build !windows && !linux

package app

import "time"

// suspendedClock: not known here; wakeDetector falls back to the clocks.
var suspendedClock = func() (time.Duration, bool) { return 0, false }
