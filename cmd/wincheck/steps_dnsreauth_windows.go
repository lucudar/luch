package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"luch/internal/model"
)

// dnsReauthStep: DNS through the TUN while the WFP policy of the computer changes. Any
// change (a Windows Firewall rule, another program's filters, our own kill switch going
// on) makes Windows authorize open flows again; for the answer of a query already sent
// this happens on the way in. In runs 51675344183 and 51675347678 such an answer from the
// TUN's DNS was dropped (msFwpDirection IN, reauthReason 1) by a filter of another
// sublayer while ours permitted it, each time right after "connected", when Windows sets
// up the new adapter (network profile, firewall). Here queries with fresh names go to the
// TUN's DNS for 5 s from the moment "connected" comes, three connects in a row, then for
// 10 s while the policy is changed on purpose (a firewall rule added and deleted, the
// firewall's default policy set again, the TUN's network category switched). No answer may
// be lost, for Xray and sing-box, with the kill switch off and on; a lost one names the
// WFP filter that dropped it.
func dnsReauthStep() {
	if !expect(isAdmin(), "elevated", "TUN needs administrator rights: %v", isAdmin()) {
		return
	}
	phys, ip, idx := physical()
	logf("physical adapter %q %s index %d", phys, ip, idx)
	if !ip.IsValid() {
		fail("physical adapter", "no IPv4 on %q", phys)
		return
	}
	bound := boundDialer(idx)
	if out, err := cmdOut("netsh", "wfp", "set", "options", "netevents=on"); err != nil {
		logf("WFP events not collected: %v %s", err, out)
	}
	const rule = "Luch reauth probe"
	atCleanup(func() { _, _ = cmdOut("netsh", "advfirewall", "firewall", "delete", "rule", "name="+rule) })
	for _, sing := range []bool{false, true} {
		var srv *testServer
		core := "Xray"
		if sing {
			core = "sing-box"
			srv = startSingServer(phys, ip)
		} else {
			srv = startXrayServer(phys, ip)
		}
		for _, ks := range []bool{false, true} {
			label := fmt.Sprintf("%s, kill switch %v", core, ks)
			h := newHarness("tun", ks)
			s, err := h.importLink(srv.link)
			if !expect(err == nil, label+": import link", "%v", err) {
				h.close()
				continue
			}
			// Right after "connected": Windows sets up the new adapter (network profile,
			// firewall), the moment the lost answers of the "DNS at once" checks fell in.
			// Three connects, queries from the moment each one says "connected".
			sentAll, lostAll, ok := 0, 0, true
			for cycle := 1; cycle <= 3; cycle++ {
				err = h.app.Connect(s.ID)
				if st := h.app.GetStatus(); !expect(err == nil && st.State == model.StateOn, fmt.Sprintf("%s: connect %d (TUN)", label, cycle), "%v; %+v", err, st) {
					dumpNet()
					ok = false
					break
				}
				sent, lost := dnsStorm(net.JoinHostPort(tunDNS(), "53"), 5*time.Second, nil)
				sentAll += sent
				lostAll += lost
				if lost > 0 {
					wfpDropReport(fmt.Sprintf("%s, after connect %d", label, cycle))
				}
				if cycle < 3 {
					_ = h.app.Disconnect()
					checkTunDown(phys, bound, fmt.Sprintf("%s after disconnect %d", label, cycle))
				}
			}
			if !ok {
				h.close()
				continue
			}
			expect(lostAll == 0, label+": no DNS answer lost right after connecting", "%d of %d lost in 3 connects", lostAll, sentAll)
			// The WFP policy changes while connected: a firewall rule added and deleted, the
			// firewall's default policy set again, the TUN's network category switched.
			dns := net.JoinHostPort(tunDNS(), "53")
			var toggles atomic.Int32
			churn := func(stop <-chan struct{}) {
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					switch i % 4 {
					case 0:
						_, _ = cmdOut("netsh", "advfirewall", "firewall", "add", "rule", "name="+rule, "dir=out", "action=allow", "protocol=UDP", "remoteport=9")
					case 1:
						_, _ = cmdOut("netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound")
					case 2:
						_, _ = cmdOut("netsh", "advfirewall", "firewall", "delete", "rule", "name="+rule)
					case 3:
						cat := []string{"Private", "Public"}[(i/4)%2]
						_, _ = ps(fmt.Sprintf("Set-NetConnectionProfile -InterfaceAlias '%s' -NetworkCategory %s -ErrorAction SilentlyContinue", tunName, cat))
					}
					toggles.Add(1)
					time.Sleep(100 * time.Millisecond)
				}
			}
			sent, lost := dnsStorm(dns, 10*time.Second, churn)
			if !expect(lost == 0, label+": no DNS answer lost while the WFP policy changes", "%d of %d lost, %d policy changes", lost, sent, toggles.Load()) {
				wfpDropReport(label + ", policy changes")
			} else {
				logf("%s: %d queries, %d policy changes, none lost", label, sent, toggles.Load())
			}
			err = dnsQuery(bound, "8.8.8.8:53", "example.com")
			expect(err != nil, label+": DNS leak still blocked after the changes", "UDP 53 bound to %s: %v", phys, err)
			_ = h.app.Disconnect()
			checkTunDown(phys, bound, label+" after disconnect")
			h.close()
		}
		_ = srv.cmd.Process.Kill()
		_ = srv.cmd.Wait()
	}
}

// dnsStorm sends a query with a fresh name every 40 ms for d, each on its own socket and
// waiting up to 2 s; side, if set, runs meanwhile until stopped. lost: unanswered ones.
func dnsStorm(server string, d time.Duration, side func(stop <-chan struct{})) (sent, lost int) {
	stop := make(chan struct{})
	var sideDone sync.WaitGroup
	if side != nil {
		sideDone.Add(1)
		go func() { defer sideDone.Done(); side(stop) }()
	}
	var wg sync.WaitGroup
	var lostN atomic.Int32
	end := time.Now().Add(d)
	for i := 0; time.Now().Before(end); i++ {
		sent++
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("r%d-%d.luch-check.example.org", time.Now().UnixNano()%1e9, i)
			if err := dnsQueryWait(server, name, 2*time.Second); err != nil {
				lostN.Add(1)
				logf("lost: %s: %v", name, err)
			}
		}(i)
		time.Sleep(40 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	sideDone.Wait()
	return sent, int(lostN.Load())
}

func dnsQueryWait(server, name string, wait time.Duration) error {
	c, err := net.DialTimeout("udp4", server, wait)
	if err != nil {
		return err
	}
	defer c.Close()
	q := []byte{0x43, 0x21, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(q); err != nil {
		return err
	}
	b := make([]byte, 1500)
	n, err := c.Read(b)
	if err != nil {
		return err
	}
	if n < 12 || b[0] != 0x43 || b[1] != 0x21 {
		return fmt.Errorf("bad answer")
	}
	return nil
}

var reauthDumps int

// wfpDropReport names the filters that dropped DNS of the TUN: the events give filter ids,
// the filter dump their names ("Xray TUN: ..." or "Luch ...").
func wfpDropReport(label string) {
	reauthDumps++
	ev := filepath.Join(*outDir, fmt.Sprintf("reauth-netevents-%d.xml", reauthDumps))
	fl := filepath.Join(*outDir, fmt.Sprintf("reauth-filters-%d.xml", reauthDumps))
	_, _ = cmdOut("netsh", "wfp", "show", "filters", "file="+fl)
	_, _ = cmdOut("netsh", "wfp", "show", "netevents", "file="+ev)
	evb, _ := os.ReadFile(ev)
	flb, _ := os.ReadFile(fl)
	tun := tunAddr4()
	counts := map[string]int{}
	for _, it := range strings.Split(string(evb), "<header>")[1:] {
		local := xmlField(it, "localAddrV4")
		a, err := netip.ParseAddr(local)
		if err != nil || !tun.IsValid() || !tun.Masked().Contains(a) || xmlField(it, "remotePort") != "53" || !strings.Contains(it, "CLASSIFY_DROP") {
			continue
		}
		id := xmlField(it, "filterId")
		key := fmt.Sprintf("filter %s %q, layer %s, %s, reauth %s", id, filterName(string(flb), id), xmlField(it, "layerId"), xmlField(it, "msFwpDirection"), xmlField(it, "reauthReason"))
		counts[key]++
	}
	var lines []string
	for k, n := range counts {
		lines = append(lines, fmt.Sprintf("%dx %s", n, k))
	}
	sort.Strings(lines)
	logf("%s: TUN DNS drops by WFP: %s (events %s, filters %s)", label, strings.Join(lines, "; "), ev, fl)
}

func xmlField(s, tag string) string {
	m := regexp.MustCompile("<" + tag + ">([^<]*)</" + tag + ">").FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return m[1]
}

func filterName(dump, id string) string {
	i := strings.Index(dump, "<filterId>"+id+"</filterId>")
	if i < 0 {
		return "?"
	}
	j := strings.LastIndex(dump[:i], "<name>")
	if j < 0 {
		return "?"
	}
	k := strings.Index(dump[j:], "</name>")
	return dump[j+6 : j+k]
}
