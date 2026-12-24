//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"luch/internal/model"
)

// The server given by name while the physical adapter's first DNS server is dead (Mentor's
// 0.3.2 log: TUN ready only after 6-12 s, "DNS answer" after exactly 8 s). Xray in TUN mode
// looks the server's name up with Go's own resolver over the adapter's DNS servers one by
// one, 5 s each, without a cache. 0.3.3 gives the core the address found beforehand.
//
// The runner gets a DNS server of ours on its own address that knows the test name, behind a
// dead first one (192.0.2.1, TEST-NET: packets vanish). Each case runs twice on the same
// build: "before" with Options.KeepServerNames (the core resolves the name, as 0.3.2) and
// "after" (the client). Only "after" is pass/fail; "before" is measured and logged.

const dnsTestName = "vpn.luch-check.test"

// deadDNS is the first DNS server of the physical adapter during this step.
const deadDNS = "192.0.2.1"

// fakeDNS answers A for dnsTestName with ip, AAAA with no records, and passes other names to
// the adapter's original DNS servers.
type fakeDNS struct {
	pc       net.PacketConn
	ip       netip.Addr
	upstream []string
	mu       sync.Mutex
	asked    int // questions for the test name
}

func startFakeDNS(ip netip.Addr, upstream []string) (*fakeDNS, error) {
	pc, err := net.ListenPacket("udp4", net.JoinHostPort(ip.String(), "53"))
	if err != nil {
		return nil, err
	}
	f := &fakeDNS{pc: pc, ip: ip, upstream: upstream}
	atCleanup(func() { pc.Close() })
	go f.serve()
	return f, nil
}

func (f *fakeDNS) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.asked }

func (f *fakeDNS) serve() {
	b := make([]byte, 1500)
	for {
		n, from, err := f.pc.ReadFrom(b)
		if err != nil {
			return
		}
		q := append([]byte(nil), b[:n]...)
		go f.answer(q, from)
	}
}

func (f *fakeDNS) answer(q []byte, from net.Addr) {
	name, qtype, end := parseQuestion(q)
	if end < 0 {
		return
	}
	if !strings.EqualFold(strings.TrimSuffix(name, "."), dnsTestName) {
		for _, up := range f.upstream {
			c, err := net.DialTimeout("udp4", net.JoinHostPort(up, "53"), time.Second)
			if err != nil {
				continue
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Write(q); err == nil {
				r := make([]byte, 1500)
				if n, err := c.Read(r); err == nil {
					_, _ = f.pc.WriteTo(r[:n], from)
					c.Close()
					return
				}
			}
			c.Close()
		}
		return
	}
	f.mu.Lock()
	f.asked++
	f.mu.Unlock()
	r := append([]byte(nil), q[:end]...)
	r[2] = 0x84 | (q[2] & 0x01) // response, authoritative, RD copied
	r[3] = 0x80                 // RA, NOERROR
	binary.BigEndian.PutUint16(r[6:], 0)
	binary.BigEndian.PutUint16(r[8:], 0)
	binary.BigEndian.PutUint16(r[10:], 0)
	if qtype == 1 {
		binary.BigEndian.PutUint16(r[6:], 1)
		a4 := f.ip.As4()
		r = append(r, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4)
		r = append(r, a4[:]...)
	}
	_, _ = f.pc.WriteTo(r, from)
}

// parseQuestion: the first question's name and type, and where it ends (-1: malformed).
func parseQuestion(q []byte) (string, uint16, int) {
	if len(q) < 17 {
		return "", 0, -1
	}
	var labels []string
	i := 12
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if l > 63 || i+1+l > len(q) {
			return "", 0, -1
		}
		labels = append(labels, string(q[i+1:i+1+l]))
		i += 1 + l
	}
	if i+5 > len(q) {
		return "", 0, -1
	}
	return strings.Join(labels, "."), binary.BigEndian.Uint16(q[i+1:]), i + 5
}

// setAdapterDNS puts the dead server first and ours second; cleanup restores the original.
func setAdapterDNS(idx int, ours netip.Addr) ([]string, error) {
	orig, _ := ps(fmt.Sprintf("(Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv4).ServerAddresses -join ' '", idx))
	upstream := strings.Fields(orig)
	restore := func() {
		_, _ = ps(fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses; Clear-DnsClientCache", idx))
		now, _ := ps(fmt.Sprintf("(Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv4).ServerAddresses -join ' '", idx))
		if strings.Join(strings.Fields(now), " ") != strings.Join(upstream, " ") && len(upstream) > 0 {
			_, _ = ps(fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses %s; Clear-DnsClientCache", idx, strings.Join(upstream, ",")))
		}
	}
	atCleanup(restore)
	out, err := ps(fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses %s,%s; Clear-DnsClientCache; (Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv4).ServerAddresses -join ' '", idx, deadDNS, ours, idx))
	if err != nil {
		return upstream, fmt.Errorf("%v: %s", err, out)
	}
	if !strings.HasPrefix(strings.TrimSpace(out), deadDNS) {
		return upstream, fmt.Errorf("adapter DNS now %q", out)
	}
	return upstream, nil
}

var tunCheckRe = regexp.MustCompile(`проверка TUN прошла за (\d+) мс`)

// nameCase is one server by name, connected through TUN once.
type nameCase struct {
	connect  time.Duration // Connect() call
	tunCheck int           // ms, from the engine log; -1 = none
	conns    []time.Duration
	failed   int // new connections that failed
	err      error
	usedIP   bool // the engine said it found the address beforehand
	logLines []string
}

func (c nameCase) summary() string {
	ds := append([]time.Duration(nil), c.conns...)
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	p := func(q float64) string {
		if len(ds) == 0 {
			return "-"
		}
		return strconv.FormatInt(ds[int(q*float64(len(ds)-1)+0.5)].Milliseconds(), 10)
	}
	return fmt.Sprintf("connect %d ms, TUN check %d ms, new connections p50 %s ms max %s ms (%d ok, %d failed), address given beforehand %v",
		c.connect.Milliseconds(), c.tunCheck, p(0.5), p(1), len(ds), c.failed, c.usedIP)
}

// longSub: a subscription of 45 other servers by name (names the fake DNS passes upstream,
// so each costs Windows' resolver the dead first server's timeout, then NXDOMAIN).
func longSub(link string) string {
	var lines []string
	for i := 0; i < 45; i++ {
		l := strings.Replace(link, "@"+dnsTestName+":", fmt.Sprintf("@s%02d.other.luch-check.test:", i), 1)
		if j := strings.LastIndex(l, "#"); j >= 0 {
			l = l[:j]
		}
		lines = append(lines, fmt.Sprintf("%s#other-%02d", l, i))
	}
	return strings.Join(lines, "\n")
}

// runNameCase connects to link (server by name) in TUN mode and opens fresh connections;
// extra: more servers imported first (a long subscription).
func runNameCase(link string, keepNames bool, srv *testServer, extra string) nameCase {
	keepServerNames = keepNames
	defer func() { keepServerNames = false }()
	h := newHarness("tun", false)
	defer h.close()
	var mu sync.Mutex
	res := nameCase{tunCheck: -1}
	h.mu.Lock()
	h.logHook = func(_ time.Time, line string) {
		mu.Lock()
		defer mu.Unlock()
		if m := tunCheckRe.FindStringSubmatch(line); m != nil && res.tunCheck < 0 {
			res.tunCheck, _ = strconv.Atoi(m[1])
		}
		if strings.Contains(line, "адрес сервера") {
			res.logLines = append(res.logLines, line)
			if strings.Contains(line, "задан именем: найден") {
				res.usedIP = true
			}
		}
	}
	h.mu.Unlock()
	if extra != "" {
		if ss, err := h.app.ImportText(extra); err != nil || len(ss) < 40 {
			res.err = fmt.Errorf("import of the long subscription: %v (%d servers)", err, len(ss))
			return res
		}
	}
	s, err := h.importLink(link)
	if err != nil || s.Unsupported != "" {
		res.err = fmt.Errorf("import: %v %s", err, s.Unsupported)
		return res
	}
	t0 := time.Now()
	err = h.app.Connect(s.ID)
	res.connect = time.Since(t0)
	if err != nil || h.app.GetStatus().State != model.StateOn {
		res.err = fmt.Errorf("connect: %v; %+v", err, h.app.GetStatus())
		_ = h.app.Disconnect()
		return res
	}
	mark := srv.logSize()
	for i := 0; i < 6; i++ {
		t := time.Now()
		_, local, err := fetch(targetIP, nil, &net.Dialer{Timeout: 15 * time.Second})
		if err != nil || !inTunNet(local) {
			res.failed++
			logf("new connection %d: local %s, %v", i+1, local, err)
			continue
		}
		res.conns = append(res.conns, time.Since(t))
	}
	if !waitFor(3*time.Second, func() bool { return srv.sawAfter(mark, "1.1.1.1") }) {
		res.err = fmt.Errorf("the test server did not see the traffic")
	}
	_ = h.app.Disconnect()
	mu.Lock()
	defer mu.Unlock()
	return res
}

func dnsNameStep() {
	if !expect(isAdmin(), "elevated", "TUN needs administrator rights: %v", isAdmin()) {
		return
	}
	phys, ip, idx := physical()
	logf("physical adapter %q %s index %d", phys, ip, idx)
	if !ip.IsValid() {
		fail("physical adapter", "no IPv4 on %q", phys)
		return
	}
	_, _ = cmdOut("netsh", "advfirewall", "firewall", "add", "rule", "name=luch-check-dns", "dir=in", "action=allow", "protocol=UDP", "localport=53")
	atCleanup(func() { _, _ = cmdOut("netsh", "advfirewall", "firewall", "delete", "rule", "name=luch-check-dns") })
	orig, _ := ps(fmt.Sprintf("(Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv4).ServerAddresses -join ' '", idx))
	dns, err := startFakeDNS(ip, strings.Fields(orig))
	if !expect(err == nil, "test DNS server on the runner", "%v", err) {
		return
	}
	upstream, err := setAdapterDNS(idx, ip)
	if !expect(err == nil, "adapter DNS: dead server first", "%v (was %v)", err, upstream) {
		return
	}
	// Controls: Windows' resolver finds the name (it moves past a dead server fast and
	// caches); Go's own resolver, as Xray uses it under TUN, waits on the dead one first.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t0 := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(ctx, dnsTestName)
	sys := time.Since(t0)
	cancel()
	expect(err == nil && len(addrs) > 0 && addrs[0] == ip.String(), "control: Windows resolver finds the test name", "%v %v in %d ms", addrs, err, sys.Milliseconds())
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	t0 = time.Now()
	addrs, err = (&net.Resolver{PreferGo: true}).LookupHost(ctx, dnsTestName)
	goRes := time.Since(t0)
	cancel()
	logf("MEASURE Go resolver (as Xray under TUN): %v %v in %d ms; Windows resolver %d ms", addrs, err, goRes.Milliseconds(), sys.Milliseconds())
	expect(err == nil, "control: Go resolver finds the test name past the dead server", "%v in %d ms", err, goRes.Milliseconds())

	vless := startXrayServer(phys, ip)
	hy, err := startHy2Server(phys, ip)
	if !expect(err == nil, "Hysteria 2 test server", "%v", err) {
		hy = nil
	}
	byName := func(link string) string {
		return strings.Replace(link, "@"+ip.String()+":", "@"+dnsTestName+":", 1)
	}
	cases := []struct {
		name string
		srv  *testServer
	}{{"VLESS", vless}}
	if hy != nil {
		cases = append(cases, struct {
			name string
			srv  *testServer
		}{"Hysteria 2", hy})
	}
	for _, c := range cases {
		link := byName(c.srv.link)
		if !expect(strings.Contains(link, "@"+dnsTestName+":"), c.name+": link by name", "") {
			continue
		}
		asked := dns.count()
		before := runNameCase(link, true, c.srv, "")
		logf("MEASURE %s by name, dead first DNS, BEFORE (core resolves the name): %s; err %v; test name asked %d times", c.name, before.summary(), before.err, dns.count()-asked)
		asked = dns.count()
		after := runNameCase(link, false, c.srv, "")
		logf("MEASURE %s by name, dead first DNS, AFTER (address given beforehand): %s; err %v; test name asked %d times", c.name, after.summary(), after.err, dns.count()-asked)
		for _, l := range after.logLines {
			logf("  engine said: %s", l)
		}
		if !expect(after.err == nil, c.name+" by name, dead first DNS: connects through TUN", "%v", after.err) {
			continue
		}
		expect(after.usedIP, c.name+": address found beforehand, not by the core", "%v", after.logLines)
		expect(after.tunCheck >= 0 && after.tunCheck < 3000, c.name+": TUN ready in under 3 s", "%d ms (before: %d ms)", after.tunCheck, before.tunCheck)
		max := time.Duration(0)
		for _, d := range after.conns {
			if d > max {
				max = d
			}
		}
		expect(after.failed == 0 && len(after.conns) > 0 && max < 2500*time.Millisecond, c.name+": every new connection in under 2.5 s", "%s (before: %s)", after.summary(), before.summary())
		// The same with 45 more servers by name in the list: Connect waits only for the chosen
		// server's name, the rest are looked up in the background.
		asked = dns.count()
		long := runNameCase(link, false, c.srv, longSub(link))
		logf("MEASURE %s by name, dead first DNS, AFTER, with 45 more servers by name: %s; err %v; test name asked %d times", c.name, long.summary(), long.err, dns.count()-asked)
		if !expect(long.err == nil, c.name+" with a long subscription: connects through TUN", "%v", long.err) {
			continue
		}
		expect(long.tunCheck >= 0 && long.tunCheck < 3000, c.name+" with a long subscription: TUN ready in under 3 s", "%d ms", long.tunCheck)
		expect(long.connect < after.connect+1500*time.Millisecond, c.name+" with a long subscription: connect not slower than with one server (+1.5 s)", "%d ms vs %d ms", long.connect.Milliseconds(), after.connect.Milliseconds())
	}
}
