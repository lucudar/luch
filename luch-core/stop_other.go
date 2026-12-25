//go:build !windows

package main

// exitOnStop: "stop" closes the instance first (the TUN goes with it), then exits.
const exitOnStop = false
