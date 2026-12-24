//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"luch/internal/model"
)

// startHy2Server is an Xray Hysteria 2 server (from the client's own core file, see
// testServer) with a fresh self-signed certificate. The link has the shape 3x-ui panels
// give (security=tls, fp=chrome, sni, pinSHA256 of the leaf certificate): 0.3.1 rejected
// exactly this shape as "unsupported parameters".
func startHy2Server(phys string, ip netip.Addr) (*testServer, error) {
	port := freeUDPPort()
	dir := filepath.Join(*outDir, "server-hy2")
	_ = os.MkdirAll(dir, 0o755)
	cert, key := selfSigned(dir)
	pemBytes, _ := os.ReadFile(cert)
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, fmt.Errorf("no certificate")
	}
	leaf := sha256.Sum256(blk.Bytes)
	pass := "hy2-check-" + fmt.Sprint(time.Now().UnixNano()%100000)
	access := filepath.Join(dir, "access.log")
	stream := map[string]any{"network": "hysteria", "security": "tls",
		"tlsSettings":      map[string]any{"alpn": []string{"h3"}, "certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}},
		"hysteriaSettings": map[string]any{"version": 2}}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "info", "access": access, "error": filepath.Join(dir, "error.log")},
		"inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "hysteria",
			"settings": map[string]any{"version": 2, "users": []any{map[string]any{"auth": pass}}}, "streamSettings": stream}},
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
		return nil, err
	}
	atCleanup(func() { _ = cmd.Process.Kill(); out.Close() })
	time.Sleep(2 * time.Second)
	if !alive(uint32(cmd.Process.Pid)) {
		b, _ := os.ReadFile(filepath.Join(dir, "stdout.log"))
		return nil, fmt.Errorf("server exited: %s", oneLine(string(b)))
	}
	// Plus the harmless extras panels add (type, udp, fastopen, empty host and ech, headerType=none, network=udp).
	q := url.Values{"security": {"tls"}, "fp": {"chrome"}, "sni": {"luch.test"}, "pinSHA256": {hex.EncodeToString(leaf[:])},
		"type": {"hysteria2"}, "udp": {"1"}, "fastopen": {"1"}, "host": {""}, "ech": {""},
		"headerType": {"none"}, "network": {"udp"}}
	link := fmt.Sprintf("hy2://%s@%s:%d?%s#%s", pass, ip, port, q.Encode(), url.PathEscape("Проверка Hysteria2 (3x-ui)"))
	return &testServer{cmd: cmd, log: access, link: link}, nil
}

// hysteriaStep: a Hysteria 2 link as panels give it is accepted and carries traffic, in
// system proxy mode and through the TUN.
func hysteriaStep() {
	phys, ip, idx := physical()
	logf("physical adapter %q %s index %d", phys, ip, idx)
	if !ip.IsValid() {
		fail("physical adapter", "no IPv4 on %q", phys)
		return
	}
	srv, err := startHy2Server(phys, ip)
	if !expect(err == nil, "Hysteria 2 test server", "%v", err) {
		return
	}
	logf("link shape: %s", strings.SplitN(srv.link, "?", 2)[0][:5]+"...?"+redactQuery(srv.link))

	// System proxy.
	orig := readProxy()
	h := newHarness("proxy", false)
	s, err := h.importLink(srv.link)
	if !expect(err == nil && s.Unsupported == "", "Hysteria 2 panel link accepted", "core %q unsupported %q notes %v err %v", s.Core, s.Unsupported, s.Notes, err) {
		h.close()
		return
	}
	logf("server core=%q protocol=%q security=%q notes=%v", s.Core, s.Protocol, s.Security, s.Notes)
	if err := h.app.Connect(s.ID); expect(err == nil, "connect Hysteria 2 (proxy)", "%v; status %+v", err, h.app.GetStatus()) {
		cur := readProxy()
		body, _, err := fetch(targetIP, proxyFrom(cur.Server), nil)
		expect(err == nil && strings.Contains(body, "ip="), "Hysteria 2: traffic via system proxy", "%v", err)
		expect(waitFor(5*time.Second, func() bool { return srv.saw("1.1.1.1:443") }), "Hysteria 2: test server saw it (proxy)", "")
	}
	_ = h.app.Disconnect()
	p := readProxy()
	expect(p.Enable == orig.Enable && p.Server == orig.Server, "Hysteria 2: proxy restored after disconnect", "now %+v, before %+v", p, orig)
	h.close()

	// TUN.
	if !expect(isAdmin(), "elevated", "TUN needs administrator rights: %v", isAdmin()) {
		return
	}
	bound := boundDialer(idx)
	h = newHarness("tun", false)
	defer h.close()
	s, err = h.importLink(srv.link)
	if !expect(err == nil && s.Unsupported == "", "Hysteria 2 link accepted (TUN)", "%v %q", err, s.Unsupported) {
		return
	}
	mark := srv.logSize()
	t0 := time.Now()
	if err := h.app.Connect(s.ID); !expect(err == nil && h.app.GetStatus().State == model.StateOn, "connect Hysteria 2 (TUN)", "%v; status %+v", err, h.app.GetStatus()) {
		dumpNet()
		return
	}
	logf("connected in %s", time.Since(t0).Round(time.Millisecond))
	expect(waitFor(3*time.Second, func() bool { return srv.logSize() > mark }), "Hysteria 2: engine's check reached the server", "")
	tunNow(srv, "Hysteria 2")
	body, local, err := fetch(targetDNS, nil, nil)
	expect(err == nil && strings.Contains(body, "ip=") && inTunNet(local), "Hysteria 2: HTTPS by name through TUN", "local %s, %v", local, err)
	err = dnsQuery(bound, "8.8.8.8:53", "example.com")
	expect(err != nil, "Hysteria 2: DNS leak blocked", "UDP 53 bound to %s: %v", phys, err)
	_ = h.app.Disconnect()
	checkTunDown(phys, bound, "after Hysteria 2")
	h.checkOnOrder("(Hysteria 2)")
	_ = net.IPv4len
}

// redactQuery names the link's parameters without values (logs are public).
func redactQuery(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return "?"
	}
	var keys []string
	for k := range u.Query() {
		keys = append(keys, k)
	}
	return strings.Join(keys, "&")
}
