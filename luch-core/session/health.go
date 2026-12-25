package session

import (
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/proxy/tun"
)

// Health counts what goes wrong inside the core, for the diagnostics file and the app's
// log: failed outbound flows by stage (DNS, TCP, TLS, authorization, no data, other), TUN
// errors, UDP packets dropped because a flow's queue was full, socket buffer sizes the OS
// actually gave. Counts only: no domains or addresses are kept.
//
// The stage comes from Xray's error text (it has no error codes), so it is a best guess:
// "other" collects what does not match.
type Health struct {
	mu        sync.Mutex
	stages    map[string]int64
	last      string
	lastAt    time.Time
	tunErrors atomic.Int64
	renews    atomic.Int64
	rerouted  atomic.Int64 // live flows closed because new rules sent them elsewhere
	started   time.Time
	buf       sockBufStats
}

var health = &Health{stages: map[string]int64{}, started: time.Now()}

// Stages a failed flow is put in.
const (
	StageDNS    = "dns"
	StageTCP    = "tcp"
	StageTLS    = "tls"
	StageAuth   = "auth"
	StageNoData = "nodata"
	StageOther  = "other"
)

// classify names the stage of an outbound failure from Xray's error text.
func classify(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "no such host"), strings.Contains(l, "lookup "), strings.Contains(l, "failed to resolve"), strings.Contains(l, "dns"):
		return StageDNS
	case strings.Contains(l, "invalid user"), strings.Contains(l, "auth"), strings.Contains(l, "unauthorized"), strings.Contains(l, "401"), strings.Contains(l, "not authenticated"):
		return StageAuth
	case strings.Contains(l, "tls"), strings.Contains(l, "reality"), strings.Contains(l, "x509"), strings.Contains(l, "certificate"), strings.Contains(l, "handshake"), strings.Contains(l, "crypto/"):
		return StageTLS
	case strings.Contains(l, "connection refused"), strings.Contains(l, "dial tcp"), strings.Contains(l, "dial udp"), strings.Contains(l, "network is unreachable"),
		strings.Contains(l, "no route to host"), strings.Contains(l, "connection reset"), strings.Contains(l, "forcibly closed"), strings.Contains(l, "connectex"), strings.Contains(l, "failed to dial"):
		return StageTCP
	case strings.Contains(l, "timeout"), strings.Contains(l, "deadline exceeded"), strings.Contains(l, "eof"), strings.Contains(l, "idle"):
		return StageNoData
	}
	return StageOther
}

func (h *Health) failed(text string) {
	st := classify(text)
	h.mu.Lock()
	h.stages[st]++
	h.last, h.lastAt = st, time.Now()
	h.mu.Unlock()
}

// Snapshot is what the "stats" request returns.
type Snapshot struct {
	Failed     map[string]int64 `json:"failed"`
	Last       string           `json:"last,omitempty"`
	LastAgoS   int64            `json:"lastAgoS,omitempty"`
	TunErrors  int64            `json:"tunErrors"`
	UDPDrops   int64            `json:"udpDrops"`
	UDPFlows   int64            `json:"udpFlows"`
	Renews     int64            `json:"renews"`
	Rerouted   int64            `json:"rerouted"`   // flows closed: the rules changed their route
	UDPMoved   int64            `json:"udpMoved"`   // UDP destinations moved to another flow, same reason
	SockBuf    sockBufStats     `json:"sockBuf"`
	Goroutines int              `json:"goroutines"`
	HeapMB     float64          `json:"heapMB"`
	UptimeS    int64            `json:"uptimeS"`
}

func (h *Health) snapshot() Snapshot {
	h.mu.Lock()
	s := Snapshot{Failed: map[string]int64{}, Last: h.last}
	for k, v := range h.stages {
		s.Failed[k] = v
	}
	if !h.lastAt.IsZero() {
		s.LastAgoS = int64(time.Since(h.lastAt).Seconds())
	}
	s.SockBuf = h.buf.copy()
	h.mu.Unlock()
	s.TunErrors = h.tunErrors.Load()
	s.UDPDrops, s.UDPFlows = tun.UDPStats()
	s.Renews = h.renews.Load()
	s.Rerouted = h.rerouted.Load()
	s.UDPMoved = tun.UDPRerouted()
	s.Goroutines = runtime.NumGoroutine()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	s.HeapMB = float64(ms.HeapAlloc) / (1 << 20)
	s.UptimeS = int64(time.Since(h.started).Seconds())
	return s
}

// Stats returns the counters so far.
func Stats() Snapshot { return health.snapshot() }

// tee counts the messages it sees and passes them on to the handler that was there.
type tee struct{ next xlog.Handler }

// Severity: info, so Xray records failed flows (it logs them at info); the handler behind
// still writes only what its own level allows.
func (t tee) Severity() xlog.Severity { return xlog.Severity_Info }

func (t tee) Handle(msg xlog.Message) {
	if g, ok := msg.(*xlog.GeneralMessage); ok && g.Severity <= xlog.Severity_Info {
		s := msg.String()
		switch {
		case strings.Contains(s, "failed to process outbound traffic"):
			health.failed(s)
		case g.Severity <= xlog.Severity_Warning && strings.Contains(s, "proxy/tun"):
			health.tunErrors.Add(1)
		}
	}
	if t.next != nil {
		if sl, ok := t.next.(xlog.SeverityLogger); ok {
			if g, ok := msg.(*xlog.GeneralMessage); ok && g.Severity > sl.Severity() {
				return
			}
		}
		t.next.Handle(msg)
	}
}

// installTee puts the counters in front of the current log handler (after the instance
// started: its log app registers its handler then).
func installTee() {
	cur := xlog.CurrentHandler()
	if _, already := cur.(tee); already {
		return
	}
	xlog.RegisterHandler(tee{next: cur})
}
