package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"luch/internal/model"
)

// fwAppStep: a program that Windows Firewall forbids to go out (an outbound block rule for
// its file) stays offline through the TUN, with the kill switch off and on. 0.3.4 first gave
// every connection from the TUN's addresses a hard WFP permit while the kill switch was on
// (43451b1), which overrode such rules without a word. Control: the same program without
// the rule gets through the TUN, before and after. Xray (VLESS) and sing-box (TUIC).
func fwAppStep() {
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
	state, _ := cmdOut("netsh", "advfirewall", "show", "allprofiles", "state")
	logf("Windows Firewall before the step: %s", oneLine(state))
	if strings.Contains(strings.ToUpper(state), "OFF") {
		_, _ = cmdOut("netsh", "advfirewall", "set", "allprofiles", "state", "on")
		atCleanup(func() { _, _ = cmdOut("netsh", "advfirewall", "set", "allprofiles", "state", "off") })
	}
	const rule = "Luch per-app block probe"
	delRule := func() { _, _ = cmdOut("netsh", "advfirewall", "firewall", "delete", "rule", "name="+rule) }
	atCleanup(delRule)
	probe, err := copyProbe()
	if !expect(err == nil, "probe program", "%v", err) {
		return
	}
	tcpPort, udpPort, err := startReauthSources(ip)
	if !expect(err == nil, "download and echo servers", "%v", err) {
		return
	}
	xsrv := startRedirectServer(phys, ip, tcpPort, udpPort)
	defer func() { _ = xsrv.cmd.Process.Kill(); _ = xsrv.cmd.Wait() }()
	ssrv := startSingServer(phys, ip)
	defer func() { _ = ssrv.cmd.Process.Kill(); _ = ssrv.cmd.Wait() }()
	type kase struct {
		name, url string
		srv       *testServer
	}
	cases := []kase{
		{"Xray", "http://" + reauthTarget + "/ok", xsrv},
		{"sing-box", "http://1.1.1.1/cdn-cgi/trace", ssrv},
	}
	for _, c := range cases {
		for _, ks := range []bool{false, true} {
			label := fmt.Sprintf("%s, kill switch %v", c.name, ks)
			h := newHarness("tun", ks)
			s, err := h.importLink(c.srv.link)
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
			ok, detail := probeFetch(probe, c.url)
			expect(ok, label+": control, no rule: the probe program gets out through the TUN", "%s", detail)
			out, err := cmdOut("netsh", "advfirewall", "firewall", "add", "rule", "name="+rule, "dir=out", "action=block", "program="+probe, "enable=yes")
			if !expect(err == nil, label+": add the outbound block rule", "%v %s", err, oneLine(out)) {
				_ = h.app.Disconnect()
				h.close()
				continue
			}
			time.Sleep(time.Second)
			ok, detail = probeFetch(probe, c.url)
			if !expect(!ok, label+": with an outbound block rule in Windows Firewall the probe program does not get out through the TUN", "%s", detail) {
				reauthDropReport(label + ", firewall rule")
			}
			delRule()
			time.Sleep(time.Second)
			ok, detail = probeFetch(probe, c.url)
			expect(ok, label+": control, rule removed: the probe program gets out through the TUN again", "%s", detail)
			if ks {
				_, _, err = fetch("https://www.msftconnecttest.com/connecttest.txt", nil, bound)
				expect(err != nil, label+": kill switch still blocks traffic outside the TUN", "HTTPS bound to %s: %v", phys, err)
			}
			err = dnsQuery(bound, "8.8.8.8:53", "example.com")
			expect(err != nil, label+": DNS leak still blocked", "UDP 53 bound to %s: %v", phys, err)
			_ = h.app.Disconnect()
			checkTunDown(phys, bound, label+" after disconnect")
			h.close()
		}
	}
}

// copyProbe copies Windows' curl.exe to a file of its own, so a firewall rule for it
// touches nothing else.
func copyProbe() (string, error) {
	src := filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe")
	b, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(*outDir, "fwapp")
	_ = os.MkdirAll(dir, 0o755)
	dst := filepath.Join(dir, "luch-fw-probe.exe")
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		return "", err
	}
	return dst, nil
}

// probeFetch: did the probe program get an HTTP answer from url, and from which local
// address (it must be the TUN's).
func probeFetch(probe, url string) (bool, string) {
	cmd := exec.Command(probe, "-s", "-o", "NUL", "--noproxy", "*", "--max-time", "6", "-w", "%{http_code} %{size_download} %{local_ip}", url)
	out, err := cmd.Output()
	f := strings.Fields(string(out))
	detail := fmt.Sprintf("curl %v: %q", err, strings.TrimSpace(string(out)))
	if err != nil || len(f) < 3 || f[0] == "000" || f[1] == "0" {
		return false, detail
	}
	if !inTunNet(f[2] + ":0") {
		return false, detail + " (not from the TUN's address)"
	}
	return true, detail
}
