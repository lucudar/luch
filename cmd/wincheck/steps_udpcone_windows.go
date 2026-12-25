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

	"golang.org/x/net/dns/dnsmessage"

	"luch/internal/model"
)

// udpConeStep: UDP from one local port through the TUN, VLESS and Hysteria 2.
//
//  1. Two STUN-like destinations through the VPN see the same external address (one
//     outbound session for both: full-cone NAT, what games, voice and STUN need).
//  2. A packet from a third address, to which the program never wrote, reaches it.
//  3. Leak cases from one local port: a direct destination first, then one through the
//     VPN (must reach the server, not leave directly); one through the VPN first, then the
//     TUN's DNS (must be answered by the core's DNS, not sent to the server).
//
// Engine luch must pass all. For xray.exe (0.3.4) results that fail are recorded as the
// starting level (skip with the reason), not as failures: they are upstream behaviour.
func udpConeStep() {
	if !expect(isAdmin(), "elevated", "TUN needs administrator rights: %v", isAdmin()) {
		return
	}
	phys, ip, idx := physical()
	logf("physical adapter %q %s index %d", phys, ip, idx)
	if !ip.IsValid() {
		fail("physical adapter", "no IPv4 on %q", phys)
		return
	}
	stun, err := startStunTrio(ip)
	if !expect(err == nil, "STUN-like servers", "%v", err) {
		return
	}
	defer stun.close()
	vless := startConeServer(phys, ip)
	hy2, err := startConeHy2(phys, ip)
	if !expect(err == nil, "Hysteria 2 server", "%v", err) {
		return
	}
	for _, srv := range []struct {
		name string
		s    *testServer
	}{{"VLESS", vless}, {"Hysteria 2", hy2}} {
		label := srv.name + ", " + *engineFlag
		h := newHarness("tun", false)
		s, err := h.importLink(srv.s.link)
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
		dst1 := &net.UDPAddr{IP: net.ParseIP(reauthTarget), Port: stun.p1}
		dst2 := &net.UDPAddr{IP: net.ParseIP(reauthTarget), Port: stun.p2}

		// 1 and 2: one local port, two destinations, then a reply from a third address.
		c, err := net.ListenUDP("udp4", nil)
		if err == nil {
			m1 := udpAsk(c, dst1, "MAP", "mapped ")
			m2 := udpAsk(c, dst2, "MAP", "mapped ")
			coneCheck(m1 != "" && m1 == m2, label+": two destinations from one local port, one external address",
				"local %s; seen by the first %q, by the second %q", c.LocalAddr(), m1, m2)
			third := udpAsk(c, dst1, "REFLECT", "third")
			coneCheck(third != "", label+": a packet from a third address reaches the program", "local %s; got %q", c.LocalAddr(), third)
			c.Close()
		}

		// 3a: direct first, then through the VPN, same local port.
		if c, err := net.ListenUDP("udp4", nil); err == nil {
			_, _ = c.WriteToUDP([]byte("direct"), &net.UDPAddr{IP: net.ParseIP("10.255.255.1"), Port: 9}) // private: routed direct
			time.Sleep(300 * time.Millisecond)
			m := udpAsk(c, dst1, "MAP", "mapped ")
			coneCheck(m != "", label+": direct then VPN from one port: the VPN packet goes through the server", "local %s; seen as %q (empty: it left outside the VPN)", c.LocalAddr(), m)
			c.Close()
		}
		// 3b: through the VPN first, then the TUN's DNS, same local port.
		if c, err := net.ListenUDP("udp4", nil); err == nil {
			m := udpAsk(c, dst1, "MAP", "mapped ")
			ans := udpDNSAsk(c, tunDNS(), fmt.Sprintf("cone-%d.example.com", time.Now().UnixNano()%1e6))
			coneCheck(m != "" && ans, label+": VPN then DNS from one port: the core's DNS answers", "local %s; server saw %q, DNS answered %v", c.LocalAddr(), m, ans)
			c.Close()
		}
		_ = h.app.Disconnect()
		h.close()
	}
}

func coneCheck(ok bool, check, detail string, a ...any) {
	if ok || *engineFlag == "luch" {
		expect(ok, check, detail, a...)
		return
	}
	skip(check, "starting level of xray.exe (0.3.4), not a Luch failure: "+detail, a...)
}

// udpAsk sends msg to dst (three tries) and returns the first reply starting with prefix,
// from any source address.
func udpAsk(c *net.UDPConn, dst *net.UDPAddr, msg, prefix string) string {
	b := make([]byte, 2048)
	for try := 0; try < 3; try++ {
		if _, err := c.WriteToUDP([]byte(msg), dst); err != nil {
			return ""
		}
		end := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(end) {
			_ = c.SetReadDeadline(end)
			n, _, err := c.ReadFromUDP(b)
			if err != nil {
				break
			}
			if s := string(b[:n]); strings.HasPrefix(s, prefix) {
				return s
			}
		}
	}
	return ""
}

// udpDNSAsk sends an A query from c to server:53 and reports whether any answer came.
func udpDNSAsk(c *net.UDPConn, server, name string) bool {
	q := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: true})
	_ = q.StartQuestions()
	_ = q.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	msg, err := q.Finish()
	if err != nil {
		return false
	}
	dst := &net.UDPAddr{IP: net.ParseIP(server), Port: 53}
	b := make([]byte, 4096)
	for try := 0; try < 3; try++ {
		if _, err := c.WriteToUDP(msg, dst); err != nil {
			return false
		}
		end := time.Now().Add(3 * time.Second)
		for time.Now().Before(end) {
			_ = c.SetReadDeadline(end)
			n, from, err := c.ReadFromUDP(b)
			if err != nil {
				break
			}
			var p dnsmessage.Parser
			if h, err := p.Start(b[:n]); err == nil && h.ID == uint16(msg[0])<<8|uint16(msg[1]) && from.Port == 53 {
				return true
			}
		}
	}
	return false
}

// stunTrio: two STUN-like servers that answer "mapped <source>" and a third that, when the
// first is asked to "REFLECT", sends "third" to that source from its own address.
type stunTrio struct {
	s1, s2, s3 *net.UDPConn
	p1, p2     int
}

func startStunTrio(ip netip.Addr) (*stunTrio, error) {
	l := func() (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(ip.AsSlice())})
	}
	t := &stunTrio{}
	var err error
	if t.s1, err = l(); err != nil {
		return nil, err
	}
	if t.s2, err = l(); err != nil {
		return nil, err
	}
	if t.s3, err = l(); err != nil {
		return nil, err
	}
	t.p1, t.p2 = t.s1.LocalAddr().(*net.UDPAddr).Port, t.s2.LocalAddr().(*net.UDPAddr).Port
	for _, s := range []*net.UDPConn{t.s1, t.s2} {
		go func(s *net.UDPConn) {
			b := make([]byte, 2048)
			for {
				n, from, err := s.ReadFromUDP(b)
				if err != nil {
					return
				}
				msg := string(b[:n])
				_, _ = s.WriteToUDP([]byte("mapped "+from.String()), from)
				if msg == "REFLECT" {
					_, _ = t.s3.WriteToUDP([]byte("third from "+t.s3.LocalAddr().String()), from)
				}
				logf("  stun %s: %q from %s", s.LocalAddr(), msg, from)
			}
		}(s)
	}
	return t, nil
}

func (t *stunTrio) close() { t.s1.Close(); t.s2.Close(); t.s3.Close() }

// coneRouting: UDP to reauthTarget goes to the STUN servers on this computer (one freedom
// outbound, the port kept: one socket for every destination of a client flow); DNS to a
// private address (the client's TUN DNS: a query that wrongly joined a VPN flow) to the
// blackhole; everything else (the engine's own TUN check: DNS and HTTPS) out directly
// through the physical adapter, as the other test servers do.
func coneRouting(phys string, ip netip.Addr) ([]any, map[string]any) {
	allow := []any{map[string]any{"action": "allow", "ip": []string{ip.String()}}}
	outs := []any{
		map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIPv4"},
			"streamSettings": map[string]any{"sockopt": map[string]any{"interface": phys}}},
		map[string]any{"tag": "cone", "protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("%s:0", ip), "firewall": allow}},
		map[string]any{"tag": "drop", "protocol": "blackhole"},
	}
	routing := map[string]any{"rules": []any{
		map[string]any{"type": "field", "ip": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, "port": "53", "outboundTag": "drop"},
		map[string]any{"type": "field", "ip": []string{reauthTarget}, "network": "udp", "outboundTag": "cone"},
	}}
	return outs, routing
}

func startConeServer(phys string, ip netip.Addr) *testServer {
	port := freePort()
	dir := filepath.Join(*outDir, "server-cone-vless")
	_ = os.MkdirAll(dir, 0o755)
	access := filepath.Join(dir, "access.log")
	outs, routing := coneRouting(phys, ip)
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "info", "access": access, "error": filepath.Join(dir, "error.log")},
		"inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": "none"}, "streamSettings": map[string]any{"network": "tcp"}}},
		"outbounds": outs, "routing": routing,
		"dns": map[string]any{"servers": []any{"1.1.1.1"}},
	}
	cmd := runServerCore(dir, cfg)
	waitFor(10*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	link := fmt.Sprintf("vless://%s@%s:%d?type=tcp&security=none&encryption=none#%s", testUUID, ip, port, url.PathEscape("Проверка UDP cone VLESS"))
	return &testServer{cmd: cmd, log: access, link: link}
}

func startConeHy2(phys string, ip netip.Addr) (*testServer, error) {
	port := freeUDPPort()
	dir := filepath.Join(*outDir, "server-cone-hy2")
	_ = os.MkdirAll(dir, 0o755)
	cert, key := selfSigned(dir)
	pemBytes, _ := os.ReadFile(cert)
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, fmt.Errorf("no certificate")
	}
	leaf := sha256.Sum256(blk.Bytes)
	pass := "hy2-cone-" + fmt.Sprint(time.Now().UnixNano()%100000)
	access := filepath.Join(dir, "access.log")
	outs, routing := coneRouting(phys, ip)
	stream := map[string]any{"network": "hysteria", "security": "tls",
		"tlsSettings":      map[string]any{"alpn": []string{"h3"}, "certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}},
		"hysteriaSettings": map[string]any{"version": 2}}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "info", "access": access, "error": filepath.Join(dir, "error.log")},
		"inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "hysteria",
			"settings": map[string]any{"version": 2, "users": []any{map[string]any{"auth": pass}}}, "streamSettings": stream}},
		"outbounds": outs, "routing": routing,
		"dns": map[string]any{"servers": []any{"1.1.1.1"}},
	}
	cmd := runServerCore(dir, cfg)
	time.Sleep(2 * time.Second)
	if !alive(uint32(cmd.Process.Pid)) {
		b, _ := os.ReadFile(filepath.Join(dir, "stdout.log"))
		return nil, fmt.Errorf("server exited: %s", oneLine(string(b)))
	}
	q := url.Values{"security": {"tls"}, "sni": {"luch.test"}, "pinSHA256": {hex.EncodeToString(leaf[:])}}
	link := fmt.Sprintf("hy2://%s@%s:%d?%s#%s", pass, ip, port, q.Encode(), url.PathEscape("Проверка UDP cone Hysteria2"))
	return &testServer{cmd: cmd, log: access, link: link}, nil
}

func runServerCore(dir string, cfg map[string]any) *exec.Cmd {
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
	return cmd
}
