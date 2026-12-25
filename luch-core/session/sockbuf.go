package session

import (
	"syscall"

	"github.com/xtls/xray-core/transport/internet"
)

// sockBufStats: the receive/send buffer sizes the OS gave the core's sockets at creation
// (Hysteria 2/QUIC speed depends on the UDP ones).
type sockBufStats struct {
	UDPSockets int64 `json:"udpSockets"`
	UDPRcvMin  int   `json:"udpRcvMin"`
	UDPRcvMax  int   `json:"udpRcvMax"`
	UDPSndMin  int   `json:"udpSndMin"`
	UDPSndMax  int   `json:"udpSndMax"`
	TCPSockets int64 `json:"tcpSockets"`
	TCPRcvMin  int   `json:"tcpRcvMin"`
	TCPSndMin  int   `json:"tcpSndMin"`
}

func (b *sockBufStats) copy() sockBufStats { return *b }

func minNZ(a, b int) int {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

func (h *Health) sawSocket(network string, rcv, snd int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b := &h.buf
	if len(network) >= 3 && network[:3] == "udp" {
		b.UDPSockets++
		b.UDPRcvMin, b.UDPSndMin = minNZ(b.UDPRcvMin, rcv), minNZ(b.UDPSndMin, snd)
		b.UDPRcvMax, b.UDPSndMax = max(b.UDPRcvMax, rcv), max(b.UDPSndMax, snd)
		return
	}
	b.TCPSockets++
	b.TCPRcvMin, b.TCPSndMin = minNZ(b.TCPRcvMin, rcv), minNZ(b.TCPSndMin, snd)
}

var sockWatch = func() bool {
	ctl := func(network, address string, c syscall.RawConn) error {
		_ = c.Control(func(fd uintptr) {
			rcv, snd := bufSizes(fd)
			health.sawSocket(network, rcv, snd)
		})
		return nil
	}
	internet.RegisterDialerController(ctl)
	internet.RegisterListenerController(ctl)
	return true
}()
