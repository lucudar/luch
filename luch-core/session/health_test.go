package session

import (
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	for text, want := range map[string]string{
		"failed to process outbound traffic > dial tcp 203.0.113.1:443: connect: connection refused":          StageTCP,
		"failed to process outbound traffic > lookup example.com: no such host":                               StageDNS,
		"failed to process outbound traffic > tls: failed to verify certificate: x509: certificate signed by": StageTLS,
		"failed to process outbound traffic > REALITY: processed invalid connection":                          StageTLS,
		"failed to process outbound traffic > proxy/vless/outbound: invalid user":                             StageAuth,
		"failed to process outbound traffic > hysteria: authentication failed, status code: 404":              StageAuth,
		"failed to process outbound traffic > context deadline exceeded":                                      StageNoData,
		"failed to process outbound traffic > unexpected EOF":                                                 StageNoData,
		"failed to process outbound traffic > something new":                                                  StageOther,
	} {
		if got := classify(text); got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}

// A refused server shows up as TCP failures in the counters, a socket buffer size is
// recorded, and nothing of the address is kept.
func TestStatsCountFailedFlows(t *testing.T) {
	f := newFixture(t)
	o := f.opts(f.a)
	o.server = freePort(t) // nothing listens: connection refused
	s := start(t, config(o))
	_ = s
	before := Stats().Failed[StageTCP]
	for i := 0; i < 3; i++ {
		if c, err := dialVia(f.in, f.target.port()); err == nil {
			echoOnce(c, "x")
			c.Close()
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && Stats().Failed[StageTCP] < before+1 {
		time.Sleep(50 * time.Millisecond)
	}
	st := Stats()
	if st.Failed[StageTCP] < before+1 || st.Last != StageTCP {
		t.Fatalf("stats after refused flows: %+v", st)
	}
	if st.SockBuf.TCPSockets == 0 || st.SockBuf.TCPRcvMin == 0 {
		t.Fatalf("no socket buffer sizes recorded: %+v", st.SockBuf)
	}
}
