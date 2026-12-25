// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Luch test for the change in udp_fullcone.go (flows keyed by source and destination).

package tun

import (
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// One source port, two destinations (as a reused socket, DHT, WebRTC, a game): each
// destination must open its own flow, i.e. be dispatched (and routed) on its own. Before
// the change the second destination joined the first flow and took its route: a packet
// meant for the VPN could leave through "direct" chosen for the first destination.
func TestLuchUDPNewDestinationIsRoutedAgain(t *testing.T) {
	var mu sync.Mutex
	dispatched := map[net.Destination]int{}
	got := map[net.Destination][]string{}
	handler := newUdpConnectionHandler(func(conn net.Conn, dest net.Destination) {
		mu.Lock()
		dispatched[dest]++
		mu.Unlock()
		b := make([]byte, 2048)
		for {
			n, err := conn.Read(b)
			if err != nil {
				return
			}
			mu.Lock()
			got[dest] = append(got[dest], string(b[:n]))
			mu.Unlock()
		}
	}, func(data []byte, src net.Destination, dst net.Destination) error { return nil })
	defer handler.closeAll()
	src := net.UDPDestination(net.IPAddress([]byte{172, 19, 0, 1}), 50000)
	direct := net.UDPDestination(net.IPAddress([]byte{77, 88, 8, 8}), 443) // e.g. routed direct
	viaVPN := net.UDPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 443)   // e.g. routed to the server
	handler.HandlePacket(src, direct, buf.FromBytes([]byte("a1")))
	handler.HandlePacket(src, viaVPN, buf.FromBytes([]byte("b1")))
	handler.HandlePacket(src, direct, buf.FromBytes([]byte("a2")))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ok := len(got[direct]) == 2 && len(got[viaVPN]) == 1
		mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if dispatched[direct] != 1 || dispatched[viaVPN] != 1 {
		t.Fatalf("dispatches per destination: %v (want one each)", dispatched)
	}
	if len(got[direct]) != 2 || got[direct][0] != "a1" || got[direct][1] != "a2" || len(got[viaVPN]) != 1 || got[viaVPN][0] != "b1" {
		t.Fatalf("packets per flow: %v", got)
	}
}

// Replies from another address of the remote side still reach the local socket (the reply
// source comes from the packet, not from the flow).
func TestLuchUDPReplyFromOtherAddress(t *testing.T) {
	type sent struct{ src, dst net.Destination }
	var mu sync.Mutex
	var out []sent
	ready := make(chan net.Conn, 1)
	handler := newUdpConnectionHandler(func(conn net.Conn, dest net.Destination) {
		ready <- conn
		b := make([]byte, 2048)
		for {
			if _, err := conn.Read(b); err != nil {
				return
			}
		}
	}, func(data []byte, src net.Destination, dst net.Destination) error {
		mu.Lock()
		out = append(out, sent{src, dst})
		mu.Unlock()
		return nil
	})
	defer handler.closeAll()
	src := net.UDPDestination(net.IPAddress([]byte{172, 19, 0, 1}), 50001)
	dst := net.UDPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 3478)
	other := net.UDPDestination(net.IPAddress([]byte{1, 0, 0, 1}), 3479)
	handler.HandlePacket(src, dst, buf.FromBytes([]byte("stun")))
	var conn net.Conn
	select {
	case conn = <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("no flow")
	}
	b := buf.FromBytes([]byte("reply"))
	b.UDP = &other
	if err := conn.(buf.Writer).WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(out) != 1 || out[0].src != other || out[0].dst != src {
		t.Fatalf("reply written as %+v", out)
	}
}
