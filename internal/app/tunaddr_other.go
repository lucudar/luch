//go:build !windows

package app

import "net/netip"

// routeNets: on Linux (tests and the server build) only interface addresses are looked at.
func routeNets(own string) []netip.Prefix { return nil }
