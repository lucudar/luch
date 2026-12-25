package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"luch/internal/model"
)

// reauthTarget is where the flows of tunReauthStep go: a public address the test server
// redirects to wincheck's own download and echo servers, so every packet passes the TUN,
// the client core and the server, and stays on the runner.
const reauthTarget = "1.2.3.4"

// tunReauthStep: ordinary traffic through the TUN while the WFP policy of the computer
// changes. With the kill switch on, Xray's "block all" (autoSystemWfpBlockLeak=all) permits
// traffic "through the TUN" only when both the local and the next-hop interface are the TUN;
// in windows-check 51677647615 / 51677651491 it dropped DNS answers of the TUN (direction IN,
// reauthReason 1) when Windows authorized flows again after a policy change. 0.3.3 gave DNS
// a hard permit; this step shows whether other traffic loses packets too. Through the TUN at
// once: a long TCP download (about 20 Mbit/s) and a UDP echo (port 7, one packet every
// 20 ms). 10 s without changes (the control), then 10 s while the policy changes as in
// dnsreauth. No UDP echo may be lost, no TCP download may break or stall for 2 s; with the
// kill switch off as well. Losses name the WFP filter that dropped them.
func tunReauthStep() {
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
	tcpPort, udpPort, err := startReauthSources(ip)
	if !expect(err == nil, "download and echo servers", "%v", err) {
		return
	}
	srv := startRedirectServer(phys, ip, tcpPort, udpPort)
	defer func() { _ = srv.cmd.Process.Kill(); _ = srv.cmd.Wait() }()
	for _, ks := range []bool{true, false} {
		label := fmt.Sprintf("Xray, kill switch %v", ks)
		h := newHarness("tun", ks)
		s, err := h.importLink(srv.link)
		if !expect(err == nil, label+": import link", "%v", err) {
			h.close()
			continue
		}
		err = h.app.Connect(s.ID)
		if st := h.app.GetStatus(); !expect(err == nil && st.State == model.StateOn, label+": connect (TUN)", "%v; %+v", err, st) {
			dumpNet()
			h.close()
			continue
		}
		mark := srv.logSize()
		ctl := measureFlows(10*time.Second, nil)
		logf("%s, control: %s", label, ctl)
		through := srv.sawAfter(mark, reauthTarget+":80 [sink]") && srv.sawAfter(mark, reauthTarget+":7 [echo]")
		if !expect(ctl.healthy() && through, label+": TCP download and UDP echo through the TUN (control, no policy change)", "%s; seen on the server: %v", ctl, through) {
			reauthDropReport(label + ", control")
		} else {
			var toggles atomic.Int32
			got := measureFlows(10*time.Second, policyChurn(rule, &toggles))
			logf("%s, policy changes (%d): %s", label, toggles.Load(), got)
			if !expect(got.healthy(), label+": no TCP break or stall and no UDP echo lost while the WFP policy changes", "%s; %d policy changes; control: %s", got, toggles.Load(), ctl) {
				reauthDropReport(label + ", policy changes")
			}
		}
		err = dnsQuery(bound, "8.8.8.8:53", "example.com")
		expect(err != nil, label+": DNS leak still blocked after the changes", "UDP 53 bound to %s: %v", phys, err)
		if ks {
			_, _, err = fetch("https://www.msftconnecttest.com/connecttest.txt", nil, bound)
			expect(err != nil, label+": kill switch still blocks traffic outside the TUN", "HTTPS bound to %s: %v", phys, err)
		}
		_ = h.app.Disconnect()
		checkTunDown(phys, bound, label+" after disconnect")
		h.close()
	}
}

// policyChurn changes the WFP policy every 100 ms until stopped: a firewall rule added, the
// firewall's default policy set again, the rule deleted, the TUN's network category switched.
func policyChurn(rule string, toggles *atomic.Int32) func(stop <-chan struct{}) {
	return func(stop <-chan struct{}) {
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
}

// startReauthSources runs, on the physical address, an HTTP server whose /stream sends
// about 20 Mbit/s until the client goes, and a UDP echo server.
func startReauthSources(ip netip.Addr) (tcpPort, udpPort int, err error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		return 0, 0, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("/bulk", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		chunk := make([]byte, 256<<10)
		for r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		f, _ := w.(http.Flusher)
		chunk := make([]byte, 32<<10)
		tick := time.NewTicker(12 * time.Millisecond)
		defer tick.Stop()
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if f != nil {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
			}
		}
	})
	hs := &http.Server{Handler: mux}
	go func() { _ = hs.Serve(ln) }()
	atCleanup(func() { _ = hs.Close() })
	uc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		return 0, 0, err
	}
	atCleanup(func() { _ = uc.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := uc.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = uc.WriteToUDP(b[:n], from)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, uc.LocalAddr().(*net.UDPAddr).Port, nil
}

// startRedirectServer: a VLESS server (run from the client's core folder, see testServer)
// that sends reauthTarget:80 to the download server and reauthTarget:7 to the echo server.
// Xray 26 freedom blocks private targets for VLESS inbounds unless a firewall rule allows
// them.
func startRedirectServer(phys string, ip netip.Addr, tcpPort, udpPort int) *testServer {
	port := freePort()
	dir := filepath.Join(*outDir, "server-reauth")
	_ = os.MkdirAll(dir, 0o755)
	access := filepath.Join(dir, "access.log")
	allow := []any{map[string]any{"action": "allow", "ip": []string{ip.String()}}}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "info", "access": access, "error": filepath.Join(dir, "error.log")},
		"inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": "none"}, "streamSettings": map[string]any{"network": "tcp"}}},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIPv4"},
				"streamSettings": map[string]any{"sockopt": map[string]any{"interface": phys}}},
			map[string]any{"tag": "sink", "protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("%s:%d", ip, tcpPort), "firewall": allow}},
			map[string]any{"tag": "echo", "protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("%s:%d", ip, udpPort), "firewall": allow}},
		},
		"routing": map[string]any{"rules": []any{
			map[string]any{"type": "field", "ip": []string{reauthTarget}, "port": "80", "network": "tcp", "outboundTag": "sink"},
			map[string]any{"type": "field", "ip": []string{reauthTarget}, "port": "7", "network": "udp", "outboundTag": "echo"},
		}},
		"dns": map[string]any{"servers": []any{"1.1.1.1"}},
	}
	b, _ := json.MarshalIndent(cfg, "", " ")
	path := filepath.Join(dir, "config.json")
	_ = os.WriteFile(path, b, 0o600)
	cmd := exec.Command(filepath.Join(*coreDir, "xray.exe"), "run", "-c", path)
	out, _ := os.Create(filepath.Join(dir, "stdout.log"))
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		panic(fmt.Sprintf("xray server: %v", err))
	}
	atCleanup(func() { _ = cmd.Process.Kill(); out.Close() })
	waitFor(10*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	link := fmt.Sprintf("vless://%s@%s:%d?type=tcp&security=none&encryption=none#%s", testUUID, ip, port, url.PathEscape("Проверка Xray redirect"))
	return &testServer{cmd: cmd, log: access, link: link}
}

type flowStats struct {
	tcpBytes  int64
	tcpBreaks int
	tcpErrs   []string
	maxGap    time.Duration
	udpSent   int
	udpLost   int
	dur       time.Duration
}

func (f flowStats) healthy() bool {
	return f.tcpBytes > 0 && f.tcpBreaks == 0 && f.maxGap < 2*time.Second && f.udpSent > 0 && f.udpLost == 0
}

func (f flowStats) String() string {
	s := fmt.Sprintf("TCP %.1f Mbit/s, %d breaks, longest stall %d ms; UDP echo %d lost of %d",
		float64(f.tcpBytes)*8/f.dur.Seconds()/1e6, f.tcpBreaks, f.maxGap.Milliseconds(), f.udpLost, f.udpSent)
	if len(f.tcpErrs) > 0 {
		s += "; TCP errors: " + strings.Join(f.tcpErrs, " | ")
	}
	return s
}

// measureFlows runs the TCP download and the UDP echo through the TUN for d; side, if set,
// runs meanwhile until stopped. A broken download is counted and opened again.
func measureFlows(d time.Duration, side func(stop <-chan struct{})) flowStats {
	var st flowStats
	st.dur = d
	stop := make(chan struct{})
	var wg sync.WaitGroup
	if side != nil {
		wg.Add(1)
		go func() { defer wg.Done(); side(stop) }()
	}
	end := time.Now().Add(d)
	var mu sync.Mutex
	wg.Add(2)
	go func() { // TCP
		defer wg.Done()
		for time.Now().Before(end) {
			n, gap, err := tcpDownload(end)
			mu.Lock()
			st.tcpBytes += n
			if gap > st.maxGap {
				st.maxGap = gap
			}
			if err != nil && time.Now().Before(end.Add(-100*time.Millisecond)) {
				st.tcpBreaks++
				if len(st.tcpErrs) < 3 {
					st.tcpErrs = append(st.tcpErrs, err.Error())
				}
			}
			mu.Unlock()
			if err != nil {
				time.Sleep(200 * time.Millisecond)
			}
		}
	}()
	go func() { // UDP
		defer wg.Done()
		sent, lost, err := udpEcho(end)
		mu.Lock()
		st.udpSent, st.udpLost = sent, lost
		if err != nil {
			st.udpLost = -1
			st.tcpErrs = append(st.tcpErrs, "UDP: "+err.Error())
		}
		mu.Unlock()
	}()
	// Wait for the flows, then stop the side job.
	done := make(chan struct{})
	go func() {
		for time.Now().Before(end.Add(1500 * time.Millisecond)) {
			time.Sleep(100 * time.Millisecond)
		}
		close(done)
	}()
	<-done
	close(stop)
	wg.Wait()
	return st
}

// tcpDownload reads /stream from reauthTarget until end. gap: the longest time without data.
func tcpDownload(end time.Time) (n int64, gap time.Duration, err error) {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(reauthTarget, "80"), 3*time.Second)
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = fmt.Fprintf(c, "GET /stream HTTP/1.1\r\nHost: %s\r\nUser-Agent: luch-check\r\n\r\n", reauthTarget); err != nil {
		return 0, 0, err
	}
	br := bufio.NewReaderSize(c, 64<<10)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	buf := make([]byte, 64<<10)
	last := time.Now()
	for time.Now().Before(end) {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		k, e := resp.Body.Read(buf)
		now := time.Now()
		if k > 0 {
			if g := now.Sub(last); g > gap {
				gap = g
			}
			last = now
			n += int64(k)
		}
		if e != nil {
			if g := now.Sub(last); g > gap {
				gap = g
			}
			return n, gap, e
		}
	}
	return n, gap, nil
}

// udpEcho sends a numbered packet to reauthTarget:7 every 20 ms until end and counts the
// ones whose echo did not come back within a second after the last one.
func udpEcho(end time.Time) (sent, lost int, err error) {
	c, err := net.Dial("udp4", net.JoinHostPort(reauthTarget, "7"))
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	var mu sync.Mutex
	got := map[uint32]bool{}
	go func() {
		b := make([]byte, 2048)
		for {
			_ = c.SetReadDeadline(end.Add(time.Second))
			n, err := c.Read(b)
			if err != nil {
				return
			}
			if n >= 8 && string(b[4:8]) == "luch" {
				mu.Lock()
				got[binary.BigEndian.Uint32(b)] = true
				mu.Unlock()
			}
		}
	}()
	pkt := make([]byte, 200)
	copy(pkt[4:], "luch")
	for i := uint32(0); time.Now().Before(end); i++ {
		binary.BigEndian.PutUint32(pkt, i)
		if _, err := c.Write(pkt); err == nil {
			sent++
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(time.Second)
	mu.Lock()
	defer mu.Unlock()
	return sent, sent - len(got), nil
}

// reauthDropReport names the WFP filters that dropped packets of the flows: through the TUN
// (local address the TUN's, remote reauthTarget) and the local legs (server to wincheck).
func reauthDropReport(label string) {
	reauthDumps++
	ev := filepath.Join(*outDir, fmt.Sprintf("tunreauth-netevents-%d.xml", reauthDumps))
	fl := filepath.Join(*outDir, fmt.Sprintf("tunreauth-filters-%d.xml", reauthDumps))
	_, _ = cmdOut("netsh", "wfp", "show", "filters", "file="+fl)
	_, _ = cmdOut("netsh", "wfp", "show", "netevents", "file="+ev)
	evb, _ := os.ReadFile(ev)
	flb, _ := os.ReadFile(fl)
	tun := tunAddr4()
	counts := map[string]int{}
	for _, it := range strings.Split(string(evb), "<header>")[1:] {
		if !strings.Contains(it, "CLASSIFY_DROP") {
			continue
		}
		local, remote := xmlField(it, "localAddrV4"), xmlField(it, "remoteAddrV4")
		a, err := netip.ParseAddr(local)
		where := ""
		switch {
		case err == nil && tun.IsValid() && tun.Masked().Contains(a) && remote == reauthTarget:
			where = "TUN " + xmlField(it, "remotePort")
		case local == remote && local != "":
			where = "local leg"
		default:
			continue
		}
		id := xmlField(it, "filterId")
		key := fmt.Sprintf("%s: filter %s %q, layer %s, %s, reauth %s", where, id, filterName(string(flb), id), xmlField(it, "layerId"), xmlField(it, "msFwpDirection"), xmlField(it, "reauthReason"))
		counts[key]++
	}
	var lines []string
	for k, n := range counts {
		lines = append(lines, fmt.Sprintf("%dx %s", n, k))
	}
	sort.Strings(lines)
	logf("%s: WFP drops: %s (events %s, filters %s)", label, strings.Join(lines, "; "), ev, fl)
}
