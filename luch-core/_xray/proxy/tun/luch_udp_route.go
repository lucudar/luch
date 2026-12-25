// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Luch addition to Xray-core proxy/tun (new file), used by udp_fullcone.go.

package tun

import (
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
)

// UDPRouteFunc names the route a UDP packet from src to dst takes (the outbound tag, or
// any string that differs between different routes).
type UDPRouteFunc func(src, dst net.Destination) string

var (
	udpRoute      atomic.Pointer[UDPRouteFunc]
	udpGeneration atomic.Uint64
	udpDrops      atomic.Int64 // packets dropped: a flow's queue was full
	udpFlows      atomic.Int64 // flows open now
	udpRerouted   atomic.Int64 // destinations moved to another flow after the rules changed
)

// UDPStats: packets dropped so far because a flow's queue was full, and flows open now.
func UDPStats() (drops, flows int64) { return udpDrops.Load(), udpFlows.Load() }

// SetUDPRoute makes the TUN's UDP flows route-aware (nil: upstream behaviour, a flow per
// source). luch-core sets it once its instance runs: the process has one instance.
func SetUDPRoute(f UDPRouteFunc) {
	if f == nil {
		udpRoute.Store(nil)
		return
	}
	udpRoute.Store(&f)
}

// UDPRerouted: destinations that left their flow because the rules changed their route.
func UDPRerouted() int64 { return udpRerouted.Load() }

// NextUDPGeneration starts a new routing generation (after routing or outbounds changed):
// a packet to a new destination no longer joins a flow opened under the previous rules,
// and a destination already carried by a flow is routed again on its next packet (it
// moves to another flow if its route changed).
func NextUDPGeneration() { udpGeneration.Add(1) }

func udpRouteOf(src, dst net.Destination) (route string, gen uint64, routed bool) {
	f := udpRoute.Load()
	if f == nil {
		return "", 0, false
	}
	gen = udpGeneration.Load()
	return (*f)(src, dst), gen, true
}
