//go:build windows

package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// netem delays and drops packets on chosen local ports with WinDivert (CI only, never in
// the app). Client, test server and download server share the runner, so their traffic is
// loopback; WinDivert sees each loopback packet once, as outbound. A fixed delay per
// packet in both directions adds 2*delay to the round trip, like a server abroad.
type netem struct {
	h       windows.Handle
	send    *windows.LazyProc
	closeFn *windows.LazyProc
	delay   time.Duration
	loss    float64
	queue   chan pkt
	stopped atomic.Bool
	wg      sync.WaitGroup
	seen    atomic.Int64
	dropped atomic.Int64
}

type pkt struct {
	at   time.Time
	data []byte
	addr [80]byte // WINDIVERT_ADDRESS
}

// startNetem opens a WinDivert handle for filter. dir holds WinDivert.dll and WinDivert64.sys.
func startNetem(dir, filter string, delay time.Duration, loss float64) (*netem, error) {
	if dir == "" {
		return nil, errors.New("no -windivert folder")
	}
	dll := windows.NewLazyDLL(filepath.Join(dir, "WinDivert.dll"))
	open := dll.NewProc("WinDivertOpen")
	if err := open.Find(); err != nil {
		return nil, err
	}
	f, _ := windows.BytePtrFromString(filter)
	// layer 0 = NETWORK, priority 0, flags 0
	r, _, err := open.Call(uintptr(unsafe.Pointer(f)), 0, 0, 0)
	if windows.Handle(r) == windows.InvalidHandle {
		return nil, fmt.Errorf("WinDivertOpen: %v", err)
	}
	n := &netem{h: windows.Handle(r), send: dll.NewProc("WinDivertSend"), closeFn: dll.NewProc("WinDivertClose"),
		delay: delay, loss: loss, queue: make(chan pkt, 1<<16)}
	recv := dll.NewProc("WinDivertRecv")
	n.wg.Add(2)
	go func() {
		defer n.wg.Done()
		defer close(n.queue)
		buf := make([]byte, 0xFFFF+64)
		for {
			var p pkt
			var got uint32
			r, _, _ := recv.Call(uintptr(n.h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&got)), uintptr(unsafe.Pointer(&p.addr[0])))
			if r == 0 {
				if n.stopped.Load() {
					return
				}
				continue
			}
			n.seen.Add(1)
			if n.loss > 0 && rand.Float64() < n.loss {
				n.dropped.Add(1)
				continue
			}
			p.at = time.Now().Add(n.delay)
			p.data = append([]byte(nil), buf[:got]...)
			select {
			case n.queue <- p:
			default:
				n.dropped.Add(1) // queue full: a router would drop too
			}
		}
	}()
	go func() {
		defer n.wg.Done()
		for p := range n.queue {
			if d := time.Until(p.at); d > 0 {
				time.Sleep(d)
			}
			var sent uint32
			n.send.Call(uintptr(n.h), uintptr(unsafe.Pointer(&p.data[0])), uintptr(len(p.data)), uintptr(unsafe.Pointer(&sent)), uintptr(unsafe.Pointer(&p.addr[0])))
		}
	}()
	return n, nil
}

func (n *netem) Close() {
	if n == nil || n.stopped.Swap(true) {
		return
	}
	n.closeFn.Call(uintptr(n.h))
	done := make(chan struct{})
	go func() { n.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	logf("netem: %d packets seen, %d dropped", n.seen.Load(), n.dropped.Load())
}

// portFilter matches TCP and UDP loopback packets from or to any of ports.
func portFilter(ports ...int) string {
	s := "loopback and ("
	for i, p := range ports {
		if i > 0 {
			s += " or "
		}
		s += fmt.Sprintf("tcp.SrcPort == %d or tcp.DstPort == %d or udp.SrcPort == %d or udp.DstPort == %d", p, p, p, p)
	}
	return s + ")"
}
