//go:build windows

package main

import (
	"context"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32         = windows.NewLazySystemDLL("user32.dll")
	procFindWindow = user32.NewProc("FindWindowW")
	procWindowRect = user32.NewProc("GetWindowRect")
)

func findWindow(title *uint16) uintptr {
	h, _, _ := procFindWindow.Call(0, uintptr(unsafe.Pointer(title)))
	return h
}

func windowRect(h uintptr) [4]int32 {
	var r [4]int32
	procWindowRect.Call(h, uintptr(unsafe.Pointer(&r)))
	return r
}

// lookupCtx bounds a DNS lookup; the timer releases it.
func lookupCtx() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	time.AfterFunc(9*time.Second, cancel)
	return ctx
}
