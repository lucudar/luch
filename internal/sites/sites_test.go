package sites

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	for _, tt := range []struct {
		name, state string
		delay       time.Duration
		status      int
		freeze      bool
	}{
		{"ok", "ok", 0, 200, false},
		{"slow", "slow", 100 * time.Millisecond, 200, false},
		{"before-first-byte", "down", 350 * time.Millisecond, 200, false},
		{"freeze", "blocked", 0, 200, true},
		{"restricted", "blocked", 0, 451, false},
		{"forbidden", "blocked", 0, 403, false},
		{"unavailable", "down", 0, 503, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.delay > 0 {
					time.Sleep(tt.delay)
				}
				w.WriteHeader(tt.status)
				if tt.freeze {
					_, _ = w.Write([]byte(strings.Repeat("a", 16384)))
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				_, _ = w.Write([]byte("hello"))
			}))
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			got := Check(context.Background(), (&net.Dialer{}).DialContext, []Site{{"Тест", "localhost", srv.URL}}, Options{RootCAs: roots, Timeout: time.Second, StallTimeout: 200 * time.Millisecond, SlowThreshold: 70 * time.Millisecond})
			if got[0].State != tt.state {
				t.Fatalf("%+v want %s", got[0], tt.state)
			}
			if strings.Contains(got[0].Reason, srv.URL) {
				t.Fatal("URL leaked")
			}
			if tt.name == "slow" && got[0].Ms < 70 {
				t.Fatal(got)
			}
		})
	}
}
func TestFailures(t *testing.T) {
	reset, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer reset.Close()
	go func() {
		c, e := reset.Accept()
		if e == nil {
			// Reset only after the ClientHello has arrived: a reset right after accept can
			// beat the client's dial, and then the dial itself fails, which is an honest
			// "down", not the blocked TLS handshake this case is about.
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			hdr := make([]byte, 5)
			_, _ = io.ReadFull(c, hdr)
			if tcp, ok := c.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0)
			}
			c.Close()
		}
	}()
	dead, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	deadAddr := dead.Addr().String()
	dead.Close()
	for _, tt := range []struct{ url, want string }{{"https://" + reset.Addr().String(), "blocked"}, {"https://" + deadAddr, "down"}, {"http://example.com", "down"}} {
		out := Check(context.Background(), (&net.Dialer{}).DialContext, []Site{{URL: tt.url}}, Options{Timeout: time.Second})
		if out[0].State != tt.want {
			t.Fatalf("%+v", out)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	if got := Check(context.Background(), (&net.Dialer{}).DialContext, []Site{{URL: srv.URL}}, Options{}); got[0].State != "blocked" {
		t.Fatal("accepted untrusted cert", got)
	}
}
func TestParallelAndCancel(t *testing.T) {
	var mu sync.Mutex
	active, max := 0, 0
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		mu.Lock()
		active++
		if active > max {
			max = active
		}
		mu.Unlock()
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
		}
		mu.Lock()
		active--
		mu.Unlock()
		return nil, context.DeadlineExceeded
	}
	input := make([]Site, 12)
	for i := range input {
		input[i] = Site{Name: fmt.Sprint(i), URL: "https://example.com"}
	}
	got := Check(context.Background(), dial, input, Options{Parallel: 3})
	if max != 3 {
		t.Fatal(max)
	}
	for i, r := range got {
		if r.Name != fmt.Sprint(i) {
			t.Fatal("ordering")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got = Check(ctx, (&net.Dialer{}).DialContext, input, Options{})
	for _, g := range got {
		if g.State != "down" {
			t.Fatal(g)
		}
	}
}
func TestSOCKSPassword(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	errors := make(chan error, 1)
	go func() {
		c, e := ln.Accept()
		if e != nil {
			errors <- e
			return
		}
		defer c.Close()
		e = serveSOCKS(c)
		errors <- e
	}()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	got := Check(context.Background(), SOCKSDialer(ln.Addr().String(), "localuser", "localpass"), []Site{{URL: srv.URL}}, Options{RootCAs: roots})
	if got[0].State != "ok" {
		t.Fatal(got)
	}
	if e := <-errors; e != nil {
		t.Fatal(e)
	}
}
func serveSOCKS(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	read := func(n int) ([]byte, error) { b := make([]byte, n); _, e := io.ReadFull(c, b); return b, e }
	h, e := read(2)
	if e != nil {
		return e
	}
	methods, e := read(int(h[1]))
	if e != nil {
		return e
	}
	if h[0] != 5 || !strings.ContainsRune(string(methods), 2) {
		return fmt.Errorf("missing auth")
	}
	_, _ = c.Write([]byte{5, 2})
	h, e = read(2)
	if e != nil {
		return e
	}
	user, e := read(int(h[1]))
	if e != nil {
		return e
	}
	n, e := read(1)
	if e != nil {
		return e
	}
	pass, e := read(int(n[0]))
	if e != nil {
		return e
	}
	if string(user) != "localuser" || string(pass) != "localpass" {
		return fmt.Errorf("bad credentials")
	}
	_, _ = c.Write([]byte{1, 0})
	h, e = read(4)
	if e != nil {
		return e
	}
	var host string
	switch h[3] {
	case 1:
		b, e := read(4)
		if e != nil {
			return e
		}
		host = net.IP(b).String()
	case 3:
		n, e := read(1)
		if e != nil {
			return e
		}
		b, e := read(int(n[0]))
		if e != nil {
			return e
		}
		host = string(b)
	default:
		return fmt.Errorf("bad address")
	}
	port, e := read(2)
	if e != nil {
		return e
	}
	target, e := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(port))))
	if e != nil {
		return e
	}
	defer target.Close()
	_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	done := make(chan struct{})
	go func() { _, _ = io.Copy(target, c); close(done) }()
	_, _ = io.Copy(c, target)
	c.Close()
	<-done
	return nil
}
