package session

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- local fixtures: SOCKS5 "servers" A and B (count what they carry), echo targets ----

type socksServer struct {
	ln    net.Listener
	count atomic.Int64
}

func newSocks(t *testing.T) *socksServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &socksServer{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *socksServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *socksServer) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	h := make([]byte, 2)
	if _, err := io.ReadFull(r, h); err != nil {
		return
	}
	if _, err := io.ReadFull(r, make([]byte, h[1])); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	q := make([]byte, 4)
	if _, err := io.ReadFull(r, q); err != nil {
		return
	}
	var host string
	switch q[3] {
	case 1:
		ip := make([]byte, 4)
		io.ReadFull(r, ip)
		host = net.IP(ip).String()
	case 3:
		l, _ := r.ReadByte()
		d := make([]byte, l)
		io.ReadFull(r, d)
		host = string(d)
	default:
		return
	}
	pb := make([]byte, 2)
	io.ReadFull(r, pb)
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb)))))
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	s.count.Add(1)
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	// Either side closing closes both (else fds leak and Accept starts failing).
	go func() { io.Copy(up, r); up.Close(); c.Close() }()
	io.Copy(c, up)
}

type echoServer struct {
	ln       net.Listener
	accepted atomic.Int64
}

func newEcho(t *testing.T) *echoServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &echoServer{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.accepted.Add(1)
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return e
}

func (e *echoServer) port() int { return e.ln.Addr().(*net.TCPAddr).Port }

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// dialVia opens a TCP connection to 127.0.0.1:port through the SOCKS inbound of the core.
func dialVia(inPort, port int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", inPort), 2*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil {
		c.Close()
		return nil, fmt.Errorf("socks hello: %w", err)
	}
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks reply %v %v", rep, err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

func echoOnce(c net.Conn, msg string) error {
	c.SetDeadline(time.Now().Add(2 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if string(b) != msg {
		return fmt.Errorf("echo %q != %q", b, msg)
	}
	return nil
}

type cfgOpts struct {
	inPort     int
	server     int // SOCKS server port behind "proxy"
	directPort int // routed direct
	blockPort  int // routed to block, 0 = none
	dns        string
	noDirect   bool // no rule for directPort (it goes to the default, "proxy")
	extra      bool // an extra outbound "extra" and a rule to a balancer that does not exist
}

func config(o cfgOpts) []byte {
	rules := []any{}
	if !o.noDirect {
		rules = append(rules, map[string]any{"type": "field", "port": strconv.Itoa(o.directPort), "outboundTag": "direct"})
	}
	if o.extra {
		rules = append(rules, map[string]any{"type": "field", "port": "1", "balancerTag": "missing"})
	}
	if o.blockPort != 0 {
		rules = append(rules, map[string]any{"type": "field", "port": strconv.Itoa(o.blockPort), "outboundTag": "block"})
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning", "access": "none", "error": "none"},
		"inbounds": []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": o.inPort, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": false}}},
		"outbounds": []any{
			map[string]any{"tag": "proxy", "protocol": "socks", "settings": map[string]any{"address": "127.0.0.1", "port": o.server}},
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{"domainStrategy": "AsIs", "rules": rules},
	}
	if o.extra {
		cfg["outbounds"] = append(cfg["outbounds"].([]any), map[string]any{"tag": "extra", "protocol": "freedom"})
	}
	if o.dns != "" {
		cfg["dns"] = map[string]any{"servers": []string{o.dns}}
	}
	b, _ := json.Marshal(cfg)
	return b
}

type fixture struct {
	a, b           *socksServer
	target, direct *echoServer
	in             int
}

func newFixture(t *testing.T) *fixture {
	return &fixture{a: newSocks(t), b: newSocks(t), target: newEcho(t), direct: newEcho(t), in: freePort(t)}
}

func (f *fixture) opts(server *socksServer) cfgOpts {
	return cfgOpts{inPort: f.in, server: server.port(), directPort: f.direct.port()}
}

func start(t *testing.T, cfg []byte) *Session {
	s, err := Start(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// A server switch replaces only "proxy": the direct connection keeps working, the one
// through the old server is cut at once (no hanging on a dead server), new connections go
// through the new server.
func TestApplySwitchKeepsDirectCutsOld(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	d, err := dialVia(f.in, f.direct.port())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	x, err := dialVia(f.in, f.target.port())
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := echoOnce(d, "d1"); err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(x, "x1"); err != nil {
		t.Fatal(err)
	}
	if f.a.count.Load() != 1 || f.b.count.Load() != 0 {
		t.Fatalf("before: A %d B %d", f.a.count.Load(), f.b.count.Load())
	}
	res, err := s.Apply(config(f.opts(f.b)), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Replaced) != 1 || res.Replaced[0] != "proxy" || len(res.Removed) != 0 {
		t.Fatalf("replaced %v removed %v", res.Replaced, res.Removed)
	}
	t.Logf("applied in %s", res.Took)
	if err := echoOnce(d, "d2"); err != nil {
		t.Fatalf("direct connection did not survive the switch: %v", err)
	}
	x.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := x.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection through the old server still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection through the old server not cut within 3 s")
	}
	y, err := dialVia(f.in, f.target.port())
	if err != nil {
		t.Fatal(err)
	}
	defer y.Close()
	if err := echoOnce(y, "y"); err != nil {
		t.Fatal(err)
	}
	if f.b.count.Load() != 1 || f.a.count.Load() != 1 {
		t.Fatalf("after: A %d B %d", f.a.count.Load(), f.b.count.Load())
	}
}

// Under constant load, 40 switches in a row: every proxied connection goes through A or B,
// never direct and never "nowhere" (a missing tag would fall back to the default handler).
func TestApplyUnderLoadNeverLeaks(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	var ok, failed atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				c, err := dialVia(f.in, f.target.port())
				if err == nil {
					err = echoOnce(c, fmt.Sprintf("%d-%d", i, n))
					c.Close()
				}
				if err != nil {
					if failed.Add(1) <= 3 {
						t.Logf("request failed: %v", err)
					}
				} else {
					ok.Add(1)
				}
			}
		}(i)
	}
	n := 40
	if v, _ := strconv.Atoi(os.Getenv("LUCH_SWITCHES")); v > 0 {
		n = v
	}
	okAt := make([]int64, 0, n)
	for i := 0; i < n; i++ {
		okAt = append(okAt, ok.Load())
		srv := f.a
		if i%2 == 0 {
			srv = f.b
		}
		if _, err := s.Apply(config(f.opts(srv)), ""); err != nil {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if n > 40 {
		t.Logf("passed requests after each 20 switches: %v", every(okAt, 20))
		c, err := dialVia(f.in, f.target.port())
		if err == nil {
			err = echoOnce(c, "after")
			c.Close()
		}
		t.Logf("one request after the load: %v; A %d B %d", err, f.a.count.Load(), f.b.count.Load())
		if err != nil && os.Getenv("LUCH_STACK") != "" {
			buf := make([]byte, 8<<20)
			n := runtime.Stack(buf, true)
			os.WriteFile(os.Getenv("LUCH_STACK"), buf[:n], 0o644)
		}
	}
	time.Sleep(100 * time.Millisecond)
	via := f.a.count.Load() + f.b.count.Load()
	t.Logf("requests ok %d, cut by a switch %d; target accepted %d, via A %d + B %d", ok.Load(), failed.Load(), f.target.accepted.Load(), f.a.count.Load(), f.b.count.Load())
	// Every connection the target accepted was dialled by A or B (a few more dials than
	// accepts is fine: a switch can cut one between the two counters).
	if f.target.accepted.Load() > via {
		t.Fatalf("target accepted %d connections but servers carried %d: some went around them", f.target.accepted.Load(), via)
	}
	// A switch every 25 ms cuts every flow in progress on the old server: many requests
	// fail by design; enough must pass to show both servers carried traffic.
	if ok.Load() < 100 || f.a.count.Load() < 20 || f.b.count.Load() < 20 {
		t.Fatalf("too few requests passed: ok %d failed %d", ok.Load(), failed.Load())
	}
}

// What cannot change in place is refused as a whole (nothing changes) with the reason.
func TestApplyNeedsRestart(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	o := f.opts(f.b)
	o.inPort = freePort(t)
	_, err := s.Apply(config(o), "")
	var rs *ErrRestart
	if !errors.As(err, &rs) || rs.Reason != "inbounds" {
		t.Fatalf("inbound change: %v", err)
	}
	o = f.opts(f.b)
	o.dns = "1.1.1.1"
	if _, err = s.Apply(config(o), ""); !errors.As(err, &rs) || rs.Reason != "dns" {
		t.Fatalf("dns change: %v", err)
	}
	c, err := dialVia(f.in, f.target.port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echoOnce(c, "still A"); err != nil || f.a.count.Load() != 1 || f.b.count.Load() != 0 {
		t.Fatalf("old config not kept: %v A %d B %d", err, f.a.count.Load(), f.b.count.Load())
	}
}

// A config that does not build leaves the running one untouched.
func TestApplyBadConfigKeepsOld(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	var m map[string]any
	json.Unmarshal(config(f.opts(f.b)), &m)
	m["outbounds"].([]any)[0].(map[string]any)["protocol"] = "no-such-protocol"
	bad, _ := json.Marshal(m)
	if _, err := s.Apply(bad, ""); err == nil {
		t.Fatal("bad config accepted")
	}
	m["outbounds"].([]any)[0].(map[string]any)["protocol"] = "socks"
	m["routing"].(map[string]any)["rules"] = []any{map[string]any{"type": "field", "outboundTag": "proxy", "ip": []string{"geoip:no-such-code"}}}
	bad, _ = json.Marshal(m)
	if _, err := s.Apply(bad, ""); err == nil {
		t.Fatal("bad rules accepted")
	}
	c, err := dialVia(f.in, f.target.port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echoOnce(c, "A"); err != nil || f.a.count.Load() != 1 || f.b.count.Load() != 0 {
		t.Fatalf("old config not kept: %v A %d B %d", err, f.a.count.Load(), f.b.count.Load())
	}
}

// Route change in place: new rules apply to new connections; flows already running on
// unchanged handlers stay.
func TestApplyRoutes(t *testing.T) {
	f := newFixture(t)
	s := start(t, config(f.opts(f.a)))
	d, err := dialVia(f.in, f.direct.port())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	o := f.opts(f.a)
	o.blockPort = f.target.port()
	res, err := s.Apply(config(o), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Replaced) != 0 {
		t.Fatalf("a route change replaced %v", res.Replaced)
	}
	if c, err := dialVia(f.in, f.target.port()); err == nil {
		err = echoOnce(c, "blocked?")
		c.Close()
		if err == nil {
			t.Fatal("blocked target answered")
		}
	}
	if err := echoOnce(d, "direct"); err != nil {
		t.Fatalf("direct connection cut by a route change: %v", err)
	}
	if f.target.accepted.Load() != 0 {
		t.Fatal("blocked target reached")
	}
}

func every(v []int64, k int) []int64 {
	var out []int64
	for i := 0; i < len(v); i += k {
		out = append(out, v[i])
	}
	return out
}
