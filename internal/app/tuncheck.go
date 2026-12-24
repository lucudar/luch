package app

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"time"

	"luch/internal/xrayconf"
)

// tunTarget is one check: a name (asked from the TUN's DNS server) and an HTTPS URL for it.
type tunTarget struct{ host, url string }

// tunCheckTargets: two names on two networks.
var tunCheckTargets = []tunTarget{
	{"www.gstatic.com", "https://www.gstatic.com/generate_204"},
	{"cp.cloudflare.com", "https://cp.cloudflare.com/generate_204"},
}

// tunProbe proves that traffic of ordinary programs really goes through the TUN adapter.
// 0.3.0 only asked "does the internet answer?", which the physical network also answers
// before the adapter exists: on a real Windows PC "connected" came up before Xray had even
// created the adapter. Now every part must be seen in the tunnel:
//   - the adapter exists and carries the TUN address;
//   - the TUN's DNS server (an on-link peer only reachable through the adapter) answers a
//     fresh query, so neither the resolver cache nor the physical DNS can stand in for it;
//   - an HTTPS request completes AND its connection's local address is the TUN's, which is
//     only chosen when the system routes lead into the adapter.
type tunProbe struct {
	adapterUp func() bool    // the adapter exists and has a TUN address
	local     []netip.Prefix // TUN addresses: a connection from them went through the adapter
	dns       string         // host:port of the TUN's DNS server
	targets   []tunTarget
	tls       *tls.Config // nil: system roots (tests trust their own server)
}

func tunPrefixes() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix(xrayconf.TunAddr4).Masked(), netip.MustParsePrefix(xrayconf.TunAddr6).Masked()}
}

// adapterUp: an interface named name with an address in local.
func adapterUp(name string, local []netip.Prefix) func() bool {
	return func() bool {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			return false
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			if inPrefixes(p.Addr(), local) {
				return true
			}
		}
		return false
	}
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// tunCheck is Options.TunCheck by default.
func tunCheck(ctx context.Context, timeout time.Duration) error {
	local := tunPrefixes()
	p := tunProbe{adapterUp: adapterUp(tunName(), local), local: local, dns: net.JoinHostPort(xrayconf.TunDNS4, "53"), targets: tunCheckTargets}
	return p.run(ctx, timeout)
}

// run retries until timeout: Windows may take a few seconds to configure a new adapter.
func (p tunProbe) run(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	seen := false // the adapter has been seen at least once
	for {
		if p.adapterUp() {
			seen = true
			for _, t := range p.targets {
				err := p.once(ctx, t)
				if err == nil {
					return nil
				}
				last = err
			}
		} else if seen {
			last = errors.New("адаптер TUN пропал во время проверки")
		}
		select {
		case <-ctx.Done():
			switch {
			case !seen:
				return errors.New("адаптер TUN не появился или не получил адрес")
			case last != nil:
				return last
			}
			return errors.New("нет ответа")
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func (p tunProbe) once(ctx context.Context, t tunTarget) error {
	qctx, qc := context.WithTimeout(ctx, 3*time.Second)
	err := dnsAsk(qctx, p.dns, t.host)
	qc()
	if err != nil {
		return fmt.Errorf("DNS через TUN не отвечает (%s)", shortNetErr(err))
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{Proxy: nil, DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, DisableKeepAlives: true, TLSClientConfig: p.tls}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	var mu sync.Mutex
	var localAddr string
	tctx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		mu.Lock()
		localAddr = i.Conn.LocalAddr().String()
		mu.Unlock()
	}})
	req, _ := http.NewRequestWithContext(tctx, "GET", t.url, nil)
	resp, err := client.Do(req)
	mu.Lock()
	la := localAddr
	mu.Unlock()
	if la != "" {
		if ap, e := netip.ParseAddrPort(la); e == nil && !inPrefixes(ap.Addr(), p.local) {
			// Routes do not lead into the adapter (yet): this is the physical network.
			if resp != nil {
				resp.Body.Close()
			}
			return errors.New("соединения идут мимо TUN: системные маршруты не ведут в адаптер")
		}
	}
	if err != nil {
		return fmt.Errorf("соединения через TUN не устанавливаются (%s)", shortNetErr(err))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if la == "" {
		return errors.New("не удалось узнать, через какой адаптер шло соединение")
	}
	if resp.StatusCode >= 500 {
		return fmt.Errorf("соединения через TUN не устанавливаются (HTTP %d)", resp.StatusCode)
	}
	return nil
}

// dnsAsk sends one A query for name over UDP to server and waits for an answer with the
// same random ID. Any answer counts (also "no such name"): the point is that DNS answers.
func dnsAsk(ctx context.Context, server, name string) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	q := []byte{id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	if _, err := c.Write(q); err != nil {
		return err
	}
	b := make([]byte, 1500)
	for {
		n, err := c.Read(b)
		if err != nil {
			return err
		}
		if n >= 12 && b[0] == id[0] && b[1] == id[1] && b[2]&0x80 != 0 {
			return nil
		}
	}
}

func shortNetErr(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "таймаут DNS"
		}
		return "ошибка DNS: " + dnsErr.Err
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "таймаут"
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
