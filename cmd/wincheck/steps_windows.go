//go:build windows

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"luch/internal/elevate"
	"luch/internal/model"
)

const (
	targetIP  = "https://1.1.1.1/cdn-cgi/trace"
	targetDNS = "https://www.cloudflare.com/cdn-cgi/trace"
	testUUID  = "4a7c1f0e-3b2d-4c5e-8f90-1a2b3c4d5e6f"
)

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func freeUDPPort() int {
	c, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		panic(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// testServer is a server process of ours with an access log.
//
// It runs from the client's own core file (-core): a real server is on another machine, but
// here it shares the runner with the client, and with the kill switch on, the client's WFP
// filters (Xray's "all" leak filter, our own guard) let only the client's core files out.
// A server started from a copy elsewhere had its outbound connections refused there
// ("An attempt was made to access a socket in a way forbidden by its access permissions" in
// its error.log, run 51633342801), which looked like a broken tunnel. Same file, same WFP
// app identity. The checks that prove the switch closes (other programs, wincheck itself)
// are unaffected.
type testServer struct {
	cmd  *exec.Cmd
	log  string
	link string
}

func (s *testServer) pid() uint32 { return uint32(s.cmd.Process.Pid) }

// logSize marks the server's log now; sawAfter looks only at what came after.
func (s *testServer) logSize() int { b, _ := os.ReadFile(s.log); return len(b) }
func (s *testServer) sawAfter(mark int, sub string) bool {
	b, _ := os.ReadFile(s.log)
	return len(b) > mark && strings.Contains(string(b[mark:]), sub)
}

func (s *testServer) saw(sub string) bool {
	b, _ := os.ReadFile(s.log)
	return strings.Contains(string(b), sub)
}

func startXrayServer(phys string, ip netip.Addr) *testServer {
	port := freePort()
	dir := filepath.Join(*outDir, "server-xray")
	_ = os.MkdirAll(dir, 0o755)
	access := filepath.Join(dir, "access.log")
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "info", "access": access, "error": filepath.Join(dir, "error.log")},
		"inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": "none"}, "streamSettings": map[string]any{"network": "tcp"}}},
		// The server's own connections must not loop back into the client's TUN.
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIPv4"},
			"streamSettings": map[string]any{"sockopt": map[string]any{"interface": phys}}}},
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
	link := fmt.Sprintf("vless://%s@%s:%d?type=tcp&security=none&encryption=none#%s", testUUID, ip, port, url.PathEscape("Проверка Xray"))
	return &testServer{cmd: cmd, log: access, link: link}
}

func selfSigned(dir string) (cert, key string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "luch.test"}, DNSNames: []string{"luch.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kb, _ := x509.MarshalECPrivateKey(k)
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	_ = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return
}

func startSingServer(phys string, ip netip.Addr) *testServer {
	port := freeUDPPort()
	dir := filepath.Join(*outDir, "server-singbox")
	_ = os.MkdirAll(dir, 0o755)
	cert, key := selfSigned(dir)
	logPath := filepath.Join(dir, "server.log")
	pass := "check-" + fmt.Sprint(time.Now().UnixNano()%100000)
	cfg := map[string]any{
		"log": map[string]any{"level": "info", "output": logPath, "timestamp": true},
		"inbounds": []any{map[string]any{"type": "tuic", "listen": "0.0.0.0", "listen_port": port,
			"users": []any{map[string]any{"uuid": testUUID, "password": pass}}, "congestion_control": "bbr",
			"tls": map[string]any{"enabled": true, "server_name": "luch.test", "alpn": []string{"h3"}, "certificate_path": cert, "key_path": key}}},
		"outbounds": []any{map[string]any{"type": "direct", "bind_interface": phys}},
	}
	b, _ := json.MarshalIndent(cfg, "", " ")
	path := filepath.Join(dir, "config.json")
	_ = os.WriteFile(path, b, 0o600)
	cmd := exec.Command(filepath.Join(*coreDir, "sing-box.exe"), "run", "-c", path)
	out, _ := os.Create(filepath.Join(dir, "stdout.log"))
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		panic(fmt.Sprintf("sing-box server: %v", err))
	}
	atCleanup(func() { _ = cmd.Process.Kill(); out.Close() })
	time.Sleep(2 * time.Second)
	link := fmt.Sprintf("tuic://%s:%s@%s:%d?congestion_control=bbr&alpn=h3&sni=luch.test&allow_insecure=1#%s", testUUID, pass, ip, port, url.PathEscape("Проверка sing-box TUIC"))
	return &testServer{cmd: cmd, log: logPath, link: link}
}

// ---- steps ----

func schtasksStep() {
	if !expect(isAdmin(), "elevated", "runner process elevated: %v (task creation needs it)", isAdmin()) {
		return
	}
	sid, _ := elevate.UserSID()
	exe, _ := os.Executable()
	atCleanup(func() {
		for _, n := range []string{`\LuchCheck\Old020`, `\LuchCheck\App`, `\LuchCheck\Logon`, `\LuchCheck\Marker`} {
			_ = elevate.DeleteTask(n)
		}
	})
	// 1. The 0.2.0 definition (UTF-8 bytes, encoding="UTF-8") is refused by schtasks.
	err := elevate.CreateTaskRaw(`\LuchCheck\Old020`, elevate.Old020TaskXML(exe, sid))
	if err != nil {
		pass("0.2.0 XML refused", "schtasks refused the 0.2.0 task XML as reported from a real PC: %v", err)
	} else {
		fail("0.2.0 XML refused", "schtasks ACCEPTED the 0.2.0 UTF-8 XML here, so the encoding is not what broke TUN setup on that PC")
	}
	// 2. The 0.3.0 definition (UTF-16 LE with BOM) is accepted and reads back the same.
	spec := elevate.TaskSpec{Name: `\LuchCheck\App`, Exe: exe, Args: "--from-task", SID: sid}
	if err := elevate.CreateTask(spec); !expect(err == nil, "0.3.0 XML accepted", "create %s: %v", spec.Name, err) {
		return
	}
	info, ok := elevate.QueryTask(spec.Name)
	expect(ok && info.Matches(spec), "task reads back", "query: ok=%v %+v", ok, info)
	logon := elevate.TaskSpec{Name: `\LuchCheck\Logon`, Exe: exe, Args: "--from-task --minimized", SID: sid, AtLogon: true}
	err = elevate.CreateTask(logon)
	li, ok := elevate.QueryTask(logon.Name)
	expect(err == nil && ok && li.Matches(logon) && li.AtLogon, "logon task", "create: %v, query ok=%v %+v", err, ok, li)
	// 3. Starting the task runs our program elevated without a prompt.
	mark := filepath.Join(os.TempDir(), fmt.Sprintf("luch-marker-%d.txt", time.Now().UnixNano()))
	m := elevate.TaskSpec{Name: `\LuchCheck\Marker`, Exe: exe, Args: "-step marker -marker " + mark, SID: sid}
	if err := elevate.CreateTask(m); expect(err == nil, "marker task created", "%v", err) {
		err = elevate.RunTask(m.Name)
		got := waitFor(30*time.Second, func() bool { _, e := os.Stat(mark); return e == nil })
		b, _ := os.ReadFile(mark)
		expect(err == nil && got && strings.Contains(string(b), "elevated=true"), "task runs elevated", "run: %v, marker: %q", err, strings.TrimSpace(string(b)))
	}
	// 4. Removing works and a missing task is not an error.
	for _, n := range []string{spec.Name, logon.Name, m.Name} {
		err := elevate.DeleteTask(n)
		_, still := elevate.QueryTask(n)
		expect(err == nil && !still, "delete "+n, "err %v, still there %v", err, still)
	}
	expect(elevate.DeleteTask(`\LuchCheck\Missing`) == nil, "delete missing", "no error for a task that does not exist")
	// 5. A real error carries schtasks' own words.
	err = elevate.CreateTaskRaw(`\LuchCheck\Broken`, []byte("not xml"))
	expect(err != nil && len(err.Error()) > len("планировщик заданий Windows (создание задачи): "), "error text reaches the screen", "%v", err)
}

func markerStep() int {
	elevated := windows.GetCurrentProcessToken().IsElevated()
	return func() int {
		if err := os.WriteFile(*marker, []byte(fmt.Sprintf("elevated=%v pid=%d\n", elevated, os.Getpid())), 0o644); err != nil {
			return 1
		}
		return 0
	}()
}

func proxyStep() {
	phys, ip, _ := physical()
	logf("physical adapter %q %s", phys, ip)
	if !ip.IsValid() {
		fail("physical adapter", "no IPv4 on %q", phys)
		return
	}
	orig := readProxy()
	logf("system proxy before: %+v", orig)
	srv := startXrayServer(phys, ip)
	h := newHarness("proxy", false)
	s, err := h.importLink(srv.link)
	if !expect(err == nil, "import link", "%v", err) {
		return
	}
	if err := h.app.Connect(s.ID); !expect(err == nil, "connect (proxy)", "%v; status %+v", err, h.app.GetStatus()) {
		return
	}
	cur := readProxy()
	expect(cur.Enable == 1 && strings.Contains(cur.Server, "127.0.0.1:"), "system proxy set", "%+v", cur)
	proxyURL := proxyFrom(cur.Server)
	body, _, err := fetch(targetIP, proxyURL, nil)
	expect(err == nil && strings.Contains(body, "ip="), "traffic via system proxy", "via %v: %v", proxyURL, err)
	expect(waitFor(5*time.Second, func() bool { return srv.saw("1.1.1.1:443") }), "test server saw it", "access log has 1.1.1.1:443")
	// Core killed, binary gone so it cannot come back: without the kill switch the proxy
	// must be restored at once.
	coreExe := filepath.Join(*coreDir, clientCoreExe())
	var pids []uint32
	for _, p := range children(clientCoreExe()) {
		if p != srv.pid() { // the test server is a child of ours too
			pids = append(pids, p)
		}
	}
	_ = os.Rename(coreExe, coreExe+".off")
	atCleanup(func() { _ = os.Rename(coreExe+".off", coreExe) })
	for _, p := range pids {
		_ = killPID(p)
	}
	restored := waitFor(8*time.Second, func() bool { p := readProxy(); return p.Enable == orig.Enable && p.Server == orig.Server })
	expect(restored, "proxy restored after core crash", "now %+v, before %+v", readProxy(), orig)
	_, _, err = fetch(targetIP, nil, nil)
	expect(err == nil, "internet works after crash", "%v", err)
	_ = os.Rename(coreExe+".off", coreExe)
	_ = h.app.Disconnect()
	p := readProxy()
	expect(p.Enable == orig.Enable && p.Server == orig.Server, "proxy restored after disconnect", "now %+v, before %+v", p, orig)
}

func proxyFrom(v string) *url.URL {
	host := v
	if strings.Contains(v, "=") {
		for _, part := range strings.Split(v, ";") {
			if k, val, ok := strings.Cut(part, "="); ok && (k == "http" || k == "https") {
				host = val
				break
			}
		}
	}
	u, _ := url.Parse("http://" + host)
	return u
}

func tunStep(sing bool) {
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
	// Keep WFP drop events, read only if a DNS check fails (dnsFailureDetails).
	if out, err := cmdOut("netsh", "wfp", "set", "options", "netevents=on"); err != nil {
		logf("WFP events not collected: %v %s", err, out)
	}
	// Positive controls before TUN: the same probes work, so their failure later means
	// something.
	expect(dnsQuery(bound, "8.8.8.8:53", "example.com") == nil, "control: bound DNS before TUN", "UDP 8.8.8.8:53 via %s", phys)
	_, _, err := fetch(targetIP, nil, bound)
	expect(err == nil, "control: bound HTTPS before TUN", "%v", err)

	var srv *testServer
	coreName := clientCoreExe()
	if sing {
		srv = startSingServer(phys, ip)
		coreName = "sing-box.exe"
	} else {
		srv = startXrayServer(phys, ip)
	}
	// The client's core processes: children of ours with that name, not the test server.
	clientCores := func() []uint32 {
		var out []uint32
		for _, p := range children(coreName) {
			if p != srv.pid() {
				out = append(out, p)
			}
		}
		return out
	}
	h := newHarness("tun", false)
	s, err := h.importLink(srv.link)
	if !expect(err == nil, "import link", "%v", err) {
		return
	}
	logf("server %s core=%q unsupported=%q notes=%v", s.Name, s.Core, s.Unsupported, s.Notes)
	if sing {
		expect(s.Core == model.CoreSingbox, "server uses sing-box", "core %q", s.Core)
	}
	t0 := time.Now()
	mark := srv.logSize()
	err = h.app.Connect(s.ID)
	st := h.app.GetStatus()
	if !expect(err == nil && st.State == model.StateOn, "connect (TUN)", "%v; status %+v", err, st) {
		dumpNet()
		return
	}
	logf("connected in %s", time.Since(t0).Round(time.Millisecond))
	// The engine's own TUN check went through the server before "connected".
	expect(waitFor(3*time.Second, func() bool { return srv.logSize() > mark }), "engine's check reached the test server before connected", "server log grew by %d bytes", srv.logSize()-mark)
	checkTunUp(srv, phys, bound, sing)
	expect(len(clientCores()) == 1, "client core runs as our child", "%s children besides the test server (pid %d): %v", coreName, srv.pid(), clientCores())

	// Kill switch on: reconnects; normal traffic goes through the TUN at once, programs that
	// bind to the physical adapter are stopped.
	n := h.onCount()
	h.setKillSwitch(true)
	if _, ok := h.waitOn(n, 60*time.Second); expect(ok, "reconnect with kill switch", "%+v", h.app.GetStatus()) {
		tunNow(srv, "kill switch on")
		_, _, err = fetch(targetIP, nil, bound)
		expect(err != nil, "kill switch on: bypass blocked", "HTTPS bound to %s: %v", phys, err)
		err = dnsQuery(bound, "8.8.8.8:53", "example.com")
		expect(err != nil, "kill switch on: DNS bypass blocked", "UDP 53 bound to %s: %v", phys, err)
	}
	// Client core killed and unable to restart: the network stays closed. The test server
	// keeps running (0.3.0's check killed it too, so the next connect had no server).
	exe := filepath.Join(*coreDir, coreName)
	pids := clientCores()
	_ = os.Rename(exe, exe+".off")
	atCleanup(func() { _ = os.Rename(exe+".off", exe) })
	for _, p := range pids {
		_ = killPID(p)
	}
	st, ok := h.waitStatus(10*time.Second, func(s model.Status) bool { return s.NetBlocked })
	expect(ok, "kill switch closes the network after crash", "status %+v", st)
	time.Sleep(time.Second)
	_, _, err = fetch(targetIP, nil, nil)
	expect(err != nil, "crash + kill switch: no internet", "plain HTTPS: %v", err)
	_, _, err = fetch(targetIP, nil, bound)
	expect(err != nil, "crash + kill switch: bound bypass blocked", "%v", err)
	_ = os.Rename(exe+".off", exe)
	_ = h.app.Disconnect()
	st = h.app.GetStatus()
	expect(st.State == model.StateOff && !st.NetBlocked, "disconnect opens the network", "%+v", st)
	checkTunDown(phys, bound, "after kill switch + disconnect")
	expect(alive(srv.pid()), "test server still running", "pid %d", srv.pid())

	// Kill switch off: crash restores the network at once and the engine reconnects.
	h.setKillSwitch(false)
	if err := h.app.Connect(s.ID); expect(err == nil, "connect again", "%v", err) {
		tunNow(srv, "connect again")
		for _, p := range clientCores() {
			_ = killPID(p)
		}
		n := h.onCount()
		works := waitFor(15*time.Second, func() bool { _, _, e := fetch(targetIP, nil, nil); return e == nil })
		expect(works, "crash without kill switch: internet keeps working", "")
		_, ok := h.waitOn(n, 30*time.Second)
		expect(ok, "engine restarts the core", "%+v", h.app.GetStatus())
		if ok {
			tunNow(srv, "after restart")
		}
	}
	_ = h.app.Disconnect()
	checkTunDown(phys, bound, "after disconnect")

	// Several connect/disconnect cycles in a row: each one up with traffic in the tunnel at
	// once, each one fully down; the last two with the kill switch.
	for i := 1; i <= 4; i++ {
		ks := i > 2
		h.setKillSwitch(ks)
		when := fmt.Sprintf("cycle %d (kill switch %v)", i, ks)
		if err := h.app.Connect(s.ID); !expect(err == nil && h.app.GetStatus().State == model.StateOn, "connect, "+when, "%v", err) {
			dumpNet()
			_ = h.app.Disconnect()
			continue
		}
		tunNow(srv, when)
		if ks {
			_, _, err := fetch(targetIP, nil, bound)
			expect(err != nil, "bypass blocked, "+when, "HTTPS bound to %s: %v", phys, err)
		}
		_ = h.app.Disconnect()
		checkTunDown(phys, bound, "after "+when)
	}
	h.checkOnOrder("(" + strings.TrimSuffix(coreName, ".exe") + ")")
}

// tunNow checks right away, with no waiting, that traffic goes through the tunnel: called
// as soon as the engine says "connected".
func tunNow(srv *testServer, when string) {
	expect(adapterExists(tunName), "adapter present, "+when, "adapter %q", tunName)
	mark := srv.logSize()
	_, local, err := fetch(targetIP, nil, nil)
	expect(err == nil && inTunNet(local), "HTTPS through TUN at once, "+when, "local %s, %v", local, err)
	expect(waitFor(3*time.Second, func() bool { return srv.sawAfter(mark, "1.1.1.1") }), "test server saw it, "+when, "")
	err = dnsQuery(&net.Dialer{Timeout: 4 * time.Second}, net.JoinHostPort(tunDNS(), "53"), "example.com")
	expect(err == nil, "DNS through TUN at once, "+when, "%v", err)
	if err != nil {
		dnsFailureDetails(when)
	}
}

// dnsFailureDetails records, after a failed "DNS through TUN at once", what is needed to
// tell a lost answer from a slow or broken resolver: the same name again (an answer in
// under a millisecond means the core had resolved the first query and its answer did not
// reach us), a name never asked before (how long a fresh lookup takes now), and the WFP
// drop events of the last minutes. Only details: the check above has already failed.
var dnsFailures int

func dnsFailureDetails(when string) {
	dnsFailures++
	for _, name := range []string{"example.com", fmt.Sprintf("luch-check-%d.example.org", time.Now().UnixNano()%1e6)} {
		t := time.Now()
		err := dnsQuery(&net.Dialer{Timeout: 4 * time.Second}, net.JoinHostPort(tunDNS(), "53"), name)
		logf("details (%s): DNS %s again: %v in %v", when, name, err, time.Since(t).Round(time.Microsecond))
	}
	file := filepath.Join(*outDir, fmt.Sprintf("wfp-netevents-%d.xml", dnsFailures))
	out, err := cmdOut("netsh", "wfp", "show", "netevents", "file="+file)
	logf("details (%s): WFP events in %s: %v %s", when, file, err, out)
	// Which filter dropped it: the events name only a filter id; the filters (with their
	// names, "Xray TUN: ..." or "Luch kill switch") are dumped right away, while they exist.
	ffile := filepath.Join(*outDir, fmt.Sprintf("wfp-filters-%d.xml", dnsFailures))
	out, err = cmdOut("netsh", "wfp", "show", "filters", "file="+ffile)
	logf("details (%s): WFP filters in %s: %v %s", when, ffile, err, out)
	// The route and interfaces Windows uses for the TUN's DNS now.
	r, _ := ps(fmt.Sprintf("Find-NetRoute -RemoteIPAddress %s -ErrorAction SilentlyContinue | Format-List InterfaceAlias,InterfaceIndex,IPAddress,DestinationPrefix,NextHop,RouteMetric | Out-String -Width 200", tunDNS()))
	logf("details (%s): route to %s: %s", when, tunDNS(), oneLine(r))
	r, _ = ps("Get-NetIPInterface -ErrorAction SilentlyContinue | Where-Object { $_.ConnectionState -eq 'Connected' } | Format-Table ifIndex,InterfaceAlias,AddressFamily,InterfaceMetric,WeakHostSend,WeakHostReceive -AutoSize | Out-String -Width 200")
	logf("details (%s): interfaces:\n%s", when, r)
}

func checkTunUp(srv *testServer, phys string, bound *net.Dialer, sing bool) {
	expect(adapterExists(tunName), "Wintun adapter", "adapter %q present", tunName)
	routes, _ := ps(fmt.Sprintf("Get-NetRoute -InterfaceAlias '%s' -ErrorAction SilentlyContinue | ForEach-Object { $_.DestinationPrefix }", tunName))
	logf("routes on %s: %s", tunName, strings.ReplaceAll(routes, "\r\n", " "))
	expect(strings.Contains(routes, "0.0.0.0/0"), "IPv4 default route into TUN", "%s", oneLine(routes))
	expect(strings.Contains(routes, "::/0"), "IPv6 default route into TUN", "%s", oneLine(routes))
	dns, _ := ps(fmt.Sprintf("(Get-DnsClientServerAddress -InterfaceAlias '%s' -ErrorAction SilentlyContinue).ServerAddresses -join ' '", tunName))
	expect(strings.Contains(dns, tunDNS()), "DNS server on TUN", "%s (want %s)", oneLine(dns), tunDNS())
	_, local, err := fetch(targetIP, nil, nil)
	expect(err == nil && inTunNet(local), "HTTPS by IP through TUN", "local %s, %v", local, err)
	addrs, err := net.DefaultResolver.LookupHost(lookupCtx(), "www.cloudflare.com")
	expect(err == nil && len(addrs) > 0, "system DNS through TUN", "%v %v", addrs, err)
	body, local, err := fetch(targetDNS, nil, nil)
	expect(err == nil && strings.Contains(body, "ip=") && inTunNet(local), "HTTPS by name through TUN", "local %s, %v", local, err)
	if sing {
		expect(waitFor(5*time.Second, func() bool { return srv.saw("1.1.1.1:443") || srv.saw("1.1.1.1") }), "test server (sing-box) saw the traffic", "server log mentions 1.1.1.1")
	} else {
		expect(waitFor(5*time.Second, func() bool { return srv.saw("1.1.1.1:443") }), "test server (Xray) saw the traffic", "access log has 1.1.1.1:443")
	}
	err = dnsQuery(bound, "8.8.8.8:53", "example.com")
	expect(err != nil, "DNS leak blocked", "UDP 53 bound to %s: %v", phys, err)
	v6, _ := ps("Get-NetIPAddress -AddressFamily IPv6 -PrefixOrigin RouterAdvertisement,Dhcp -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -ne '" + tunName + "' } | ForEach-Object { $_.IPAddress }")
	if strings.TrimSpace(v6) == "" {
		skip("IPv6 traffic", "this machine has no global IPv6; only the ::/0 route into the TUN was checked")
	} else {
		_, local, err := fetch("https://[2606:4700:4700::1111]/cdn-cgi/trace", nil, nil)
		expect(err != nil || inTunNet(local), "IPv6 does not leave outside TUN", "local %s, %v", local, err)
	}
}

func checkTunDown(phys string, bound *net.Dialer, when string) {
	gone := waitFor(10*time.Second, func() bool { return !adapterExists(tunName) })
	expect(gone, "adapter removed "+when, "")
	routes, _ := ps(fmt.Sprintf("Get-NetRoute -InterfaceAlias '%s' -ErrorAction SilentlyContinue | ForEach-Object { $_.DestinationPrefix }", tunName))
	expect(strings.TrimSpace(routes) == "", "no routes left "+when, "%s", oneLine(routes))
	ok := waitFor(10*time.Second, func() bool {
		_, local, e := fetch(targetIP, nil, nil)
		return e == nil && !inTunNet(local)
	})
	expect(ok, "internet directly "+when, "")
	expect(dnsQuery(bound, "8.8.8.8:53", "example.com") == nil, "DNS directly "+when, "")
}

func windowStep() {
	if *exePath == "" {
		skip("window", "no -exe given")
		return
	}
	dir, _ := os.MkdirTemp("", "luch-window-*")
	ready := filepath.Join(dir, "ui-ready.txt")
	cmd := exec.Command(*exePath)
	cmd.Env = append(os.Environ(), "LUCH_DATA_DIR="+filepath.Join(dir, "data"), "LUCH_UI_READY_FILE="+ready)
	if err := cmd.Start(); !expect(err == nil, "Luch.exe starts", "%v", err) {
		return
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	atCleanup(func() { _ = cmd.Process.Kill() })
	got := waitFor(90*time.Second, func() bool { _, e := os.Stat(ready); return e == nil })
	b, _ := os.ReadFile(ready)
	expect(got, "page calls Go (WebView2 + bindings)", "%s", strings.TrimSpace(string(b)))
	title, _ := windows.UTF16PtrFromString("Luch")
	hwnd := findWindow(title)
	expect(hwnd != 0, "window exists", "FindWindow(\"Luch\") = %#x", hwnd)
	if hwnd != 0 {
		r := windowRect(hwnd)
		logf("window rect %+v", r)
		expect(r[2]-r[0] >= 880 && r[3]-r[1] >= 600, "window size", "%dx%d (outer)", r[2]-r[0], r[3]-r[1])
	}
	shot := filepath.Join(*outDir, "window.png")
	out, err := ps(`Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height; $g=[System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size); $bmp.Save('` + shot + `')`)
	if err != nil {
		skip("screenshot", "%v %s", err, out)
	} else {
		pass("screenshot", "%s (may be black on a runner without an interactive desktop)", shot)
	}
	wv := false
	for _, p := range processes() {
		if p.Name == "msedgewebview2.exe" {
			wv = true
		}
	}
	expect(wv, "WebView2 runtime processes", "msedgewebview2.exe running: %v", wv)
	// A second start passes control to the first one and exits.
	t0 := time.Now()
	second := exec.Command(*exePath)
	second.Env = cmd.Env
	err = second.Run()
	expect(err == nil && time.Since(t0) < 20*time.Second, "second start hands over", "exit %v after %s", err, time.Since(t0).Round(time.Millisecond))
	select {
	case e := <-done:
		fail("first copy keeps running", "exited: %v", e)
	default:
		pass("first copy keeps running", "")
	}
}

func cleanupStep() {
	for _, n := range []string{`\LuchCheck\Old020`, `\LuchCheck\App`, `\LuchCheck\Logon`, `\LuchCheck\Marker`, elevate.TaskApp, elevate.TaskAutostart, elevate.TaskOldHelper} {
		_ = elevate.DeleteTask(n)
	}
	for _, p := range processes() {
		if p.Name == "xray.exe" || p.Name == "sing-box.exe" || p.Name == "luch.exe" || p.Name == "luch-core.exe" {
			_ = killPID(p.PID)
		}
	}
	time.Sleep(time.Second)
	expect(!adapterExists(tunName), "no TUN adapter left", "")
	dumpNet()
}

func dumpNet() {
	out, _ := cmdOut("route", "print")
	logf("route print:\n%s", out)
	out, _ = ps("Get-NetAdapter | Format-Table -AutoSize Name,InterfaceDescription,Status | Out-String -Width 200")
	logf("adapters:\n%s", out)
	out, _ = ps("Get-DnsClientServerAddress | Format-Table -AutoSize | Out-String -Width 200")
	logf("dns:\n%s", out)
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// clientCoreExe is the process that carries the client's connection for -engine: xray.exe
// (a new one for every start and switch) or luch-core.exe (one for the session).
func clientCoreExe() string {
	if *engineFlag == "luch" {
		return "luch-core.exe"
	}
	return "xray.exe"
}
