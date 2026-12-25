package app

import (
	"syscall"
	"time"
	"unsafe"
)

var (
	procUnbiased  = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")
	procInterrupt = syscall.NewLazyDLL("api-ms-win-core-realtime-l1-1-1.dll").NewProc("QueryInterruptTime")
)

// suspendedClock: time this computer has spent asleep or hibernated since it booted.
// Interrupt time runs on through sleep; unbiased interrupt time does not (Windows keeps
// their difference as the interrupt time bias). Both in 100 ns units.
var suspendedClock = func() (time.Duration, bool) {
	if procUnbiased.Find() != nil || procInterrupt.Find() != nil {
		return 0, false
	}
	var unbiased, interrupt uint64
	if r, _, _ := procUnbiased.Call(uintptr(unsafe.Pointer(&unbiased))); r == 0 {
		return 0, false
	}
	procInterrupt.Call(uintptr(unsafe.Pointer(&interrupt)))
	if interrupt < unbiased {
		return 0, false
	}
	return time.Duration(interrupt-unbiased) * 100, true
}
