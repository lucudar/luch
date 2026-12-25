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
	// report gets one line with the timeline of the check (adapter, DNS, HTTPS), success
	// or not: on a real PC "connected" took 7-9 s, and the log said nothing about where.
	report func(string)
}

// dnsResend: how often an unanswered TUN DNS query is sent again within one attempt. A
// fresh TUN may lose the first packets; waiting the whole attempt (3 s) for one lost
// answer made connecting take 7-9 s on a real PC.
var dnsResend = 250 * time.Millisecond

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

// tunCheck is Options.TunCheck by default; report gets the timeline.
func tunCheck(ctx context.Context, timeout time.Duration, tn tunNet, report func(string)) error {
	local := tn.prefixes()
	p := tunProbe{adapterUp: adapterUp(tunName(), local), local: local, dns: net.JoinHostPort(tn.dns4().String(), "53"), targets: tunCheckTargets, report: report}
	return p.run(ctx, timeout)
}

// tunTimeline is what one check saw, for the log.
type tunTimeline struct {
	start               time.Time
	adapter, dns, https time.Duration // since start; 0 = not reached
	dnsSends, attempts  int
	// firstAsk: when the first DNS query went out; the TUN's DNS answers through the server,
	// so first answer minus first query is how long the first connection to it took.
	firstAsk time.Time
}

func (t *tunTimeline) line(err error) string {
	ms := func(d time.Duration) string {
		if d == 0 {
			return "нет"
		}
		return fmt.Sprintf("%d мс", d.Milliseconds())
	}
	s := fmt.Sprintf("адаптер с адресом: %s, ответ DNS: %s (отправок запроса: %d), HTTPS через адаптер: %s, попыток: %d",
		ms(t.adapter), ms(t.dns), t.dnsSends, ms(t.https), t.attempts)
	if t.dns > 0 && !t.firstAsk.IsZero() {
		if first := t.start.Add(t.dns).Sub(t.firstAsk); first >= 0 {
			s += fmt.Sprintf("; первое соединение через сервер (DNS через туннель): %d мс", first.Milliseconds())
		}
	}
	if err != nil {
		return fmt.Sprintf("проверка TUN не прошла за %d мс: %s", time.Since(t.start).Milliseconds(), s)
	}
	return fmt.Sprintf("проверка TUN прошла за %d мс: %s", time.Since(t.start).Milliseconds(), s)
}

// run retries until timeout: Windows may take a few seconds to configure a new adapter.
func (p tunProbe) run(ctx context.Context, timeout time.Duration) (err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tl := &tunTimeline{start: time.Now()}
	if p.report != nil {
		defer func() { p.report(tl.line(err)) }()
	}
	var last error
	seen := false // the adapter has been seen at least once
	for {
		if p.adapterUp() {
			if !seen {
				tl.adapter = time.Since(tl.start)
			}
			seen = true
			for _, t := range p.targets {
				tl.attempts++
				err := p.once(ctx, t, tl)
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
		case <-time.After(pollWait(seen)):
		}
	}
}

// pollWait: Wintun's adapter appears a few hundred ms after the core starts; it is looked
// for every 50 ms (a 300 ms step cost ~250 ms per connect), failed rounds wait 300 ms.
func pollWait(seen bool) time.Duration {
	if seen {
		return 300 * time.Millisecond
	}
	return 50 * time.Millisecond
}

func (p tunProbe) once(ctx context.Context, t tunTarget, tl *tunTimeline) error {
	qctx, qc := context.WithTimeout(ctx, 3*time.Second)
	if tl.firstAsk.IsZero() {
		tl.firstAsk = time.Now()
	}
	sends, err := dnsAsk(qctx, p.dns, t.host, dnsResend)
	qc()
	tl.dnsSends += sends
	if err != nil {
		return fmt.Errorf("DNS через TUN не отвечает (%s)", shortNetErr(err))
	}
	if tl.dns == 0 {
		tl.dns = time.Since(tl.start)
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
	tl.https = time.Since(tl.start)
	return nil
}

// dnsAsk sends an A query for name over UDP to server and waits for a real answer: the name
// exists or does not (NOERROR, NXDOMAIN). A failure answer (SERVFAIL, REFUSED...) is not one:
// Xray gives SERVFAIL when its own lookup through the server timed out (8 s), and 0.3.2
// counted that as "DNS answered". Unanswered or failed, the query is sent again every resend,
// each time under a new name: Xray merges identical questions into one lookup for up to 8 s,
// so the same name again would only wait on the stuck one. sends is how many went out.
func dnsAsk(ctx context.Context, server, name string, resend time.Duration) (sends int, err error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	end, ok := ctx.Deadline()
	if !ok {
		end = time.Now().Add(3 * time.Second)
	}
	ids := map[[2]byte]bool{}
	failed := -1 // last failure code seen
	fails := 0   // failure answers so far
	b := make([]byte, 1500)
	for {
		q := dnsQuestion(name, sends, ids)
		if _, err := c.Write(q); err != nil {
			return sends, err
		}
		sends++
		next := time.Now().Add(resend)
		if resend <= 0 || next.After(end) {
			next = end
		}
		_ = c.SetReadDeadline(next)
		for {
			n, err := c.Read(b)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && time.Now().Before(end) && ctx.Err() == nil {
					break // send again
				}
				if failed >= 0 {
					return sends, fmt.Errorf("сервер DNS отвечает ошибкой %s", rcodeName(failed))
				}
				if ctx.Err() != nil {
					return sends, ctx.Err()
				}
				return sends, err
			}
			if n < 12 || !ids[[2]byte{b[0], b[1]}] || b[2]&0x80 == 0 {
				continue
			}
			switch rc := int(b[3] & 0x0f); rc {
			case 0, 3: // NOERROR, NXDOMAIN
				return sends, nil
			default:
				failed = rc
				fails++
			}
			// The first failure: ask again at once, under a new name. Later ones wait for the
			// usual resend: a server that fails at once would otherwise be asked in a hot loop,
			// and after 65536 queries dnsQuestion finds no free id and spins forever.
			if fails == 1 && time.Now().Before(end) && ctx.Err() == nil {
				_ = c.SetReadDeadline(time.Now())
			}
		}
	}
}

// dnsQuestion builds the n-th query: the name itself first, then fresh names under it.
func dnsQuestion(name string, n int, ids map[[2]byte]bool) []byte {
	var id [2]byte
	for {
		_, _ = rand.Read(id[:])
		if !ids[id] {
			break
		}
	}
	ids[id] = true
	q := []byte{id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	name = strings.TrimSuffix(name, ".")
	if n > 0 {
		var r [4]byte
		_, _ = rand.Read(r[:])
		name = fmt.Sprintf("luch%x.%s", r, name)
	}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func rcodeName(rc int) string {
	switch rc {
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE %d", rc)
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
