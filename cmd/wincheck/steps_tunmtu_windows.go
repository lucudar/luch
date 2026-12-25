package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"luch/internal/model"
)

var udpSizes = []int{1200, 1400, 4000, 8000}

// tunMTUStep: UDP datagrams of 1200, 1400, 4000 and 8000 bytes echoed through the TUN with
// MTU 1500 and 9000, over VLESS and Hysteria 2, plus a short download through the TUN for
// both MTUs. MTU 9000 must not lose what MTU 1500 carries.
func tunMTUStep() {
	if !expect(isAdmin(), "elevated", "TUN needs administrator rights: %v", isAdmin()) {
		return
	}
	phys, ip, idx := physical()
	logf("physical adapter %q %s index %d", phys, ip, idx)
	if !ip.IsValid() {
		fail("physical adapter", "no IPv4 on %q", phys)
		return
	}
	tcpPort, udpPort, err := startReauthSources(ip)
	if !expect(err == nil, "download and echo servers", "%v", err) {
		return
	}
	vless := startRedirectServer(phys, ip, tcpPort, udpPort)
	defer func() { _ = vless.cmd.Process.Kill(); _ = vless.cmd.Wait() }()
	hy2, err := startRedirectHy2(phys, ip, tcpPort, udpPort)
	if !expect(err == nil, "Hysteria 2 redirect server", "%v", err) {
		return
	}
	defer func() { _ = hy2.cmd.Process.Kill(); _ = hy2.cmd.Wait() }()
	defer func() { buildHook = nil }()
	for _, srv := range []struct {
		name string
		s    *testServer
	}{{"VLESS", vless}, {"Hysteria 2", hy2}} {
		lost := map[int]map[int]int{}
		for _, mtu := range []int{1500, 9000} {
			label := fmt.Sprintf("%s, MTU %d", srv.name, mtu)
			m := mtu
			buildHook = func(cfg []byte) []byte { return setTunMTU(cfg, m) }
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
			if !expect(tunMTUIs(mtu), label+": the TUN adapter has this MTU", "netsh: %s", oneLine(tunMTUText())) {
				_ = h.app.Disconnect()
				h.close()
				continue
			}
			lost[mtu] = map[int]int{}
			for _, size := range udpSizes {
				sent, l, err := udpEchoSized(size, 40)
				if err != nil {
					l = sent
				}
				lost[mtu][size] = l
				logf("%s: UDP echo %d bytes: %d lost of %d (%v)", label, size, l, sent, err)
			}
			d1 := bulkDownload(1, 5*time.Second)
			d4 := bulkDownload(4, 5*time.Second)
			expect(d1 > 0 && d4 > 0, label+": download through the TUN", "1 connection %.0f Mbit/s, 4 connections %.0f Mbit/s", d1, d4)
			_ = h.app.Disconnect()
			h.close()
		}
		buildHook = nil
		if lost[1500] == nil || lost[9000] == nil {
			continue
		}
		for _, size := range udpSizes {
			expect(lost[9000][size] <= lost[1500][size], fmt.Sprintf("%s: UDP echo %d bytes, MTU 9000 loses no more than MTU 1500", srv.name, size),
				"lost of 40: MTU 1500 %d, MTU 9000 %d", lost[1500][size], lost[9000][size])
		}
		for _, size := range []int{1200, 1400} {
			expect(lost[1500][size] == 0 && lost[9000][size] == 0, fmt.Sprintf("%s: UDP echo %d bytes, nothing lost", srv.name, size),
				"lost of 40: MTU 1500 %d, MTU 9000 %d", lost[1500][size], lost[9000][size])
		}
	}
}

func tunMTUText() string {
	out, _ := cmdOut("netsh", "interface", "ipv4", "show", "subinterfaces")
	return out
}

// tunMTUIs: the TUN adapter's IPv4 MTU as Windows reports it.
func tunMTUIs(mtu int) bool {
	for _, l := range strings.Split(tunMTUText(), "\n") {
		f := strings.Fields(l)
		if len(f) >= 5 && strings.Contains(l, tunName) {
			return f[0] == fmt.Sprint(mtu)
		}
	}
	return false
}

// udpEchoSized sends n numbered datagrams of size bytes to reauthTarget:7, one every 25 ms,
// and counts those whose echo (same size) did not come back within a second.
func udpEchoSized(size, n int) (sent, lost int, err error) {
	c, err := net.Dial("udp4", net.JoinHostPort(reauthTarget, "7"))
	if err != nil {
		return 0, n, err
	}
	defer c.Close()
	var mu sync.Mutex
	got := map[uint32]bool{}
	end := time.Now().Add(time.Duration(n)*25*time.Millisecond + 1500*time.Millisecond)
	go func() {
		b := make([]byte, 65535)
		for {
			_ = c.SetReadDeadline(end)
			k, err := c.Read(b)
			if err != nil {
				return
			}
			if k == size && string(b[4:8]) == "luch" {
				mu.Lock()
				got[binary.BigEndian.Uint32(b)] = true
				mu.Unlock()
			}
		}
	}()
	pkt := make([]byte, size)
	copy(pkt[4:], "luch")
	for i := uint32(0); int(i) < n; i++ {
		binary.BigEndian.PutUint32(pkt, i)
		if _, err := c.Write(pkt); err == nil {
			sent++
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(time.Until(end))
	mu.Lock()
	defer mu.Unlock()
	return sent, n - len(got), nil
}

// bulkDownload reads /bulk from reauthTarget over conns connections for d; Mbit/s.
func bulkDownload(conns int, d time.Duration) float64 {
	var total atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	end := start.Add(d)
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("tcp4", net.JoinHostPort(reauthTarget, "80"), 3*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(end.Add(2 * time.Second))
			fmt.Fprintf(c, "GET /bulk HTTP/1.1\r\nHost: %s\r\nUser-Agent: luch-check\r\n\r\n", reauthTarget)
			resp, err := http.ReadResponse(bufio.NewReaderSize(c, 64<<10), nil)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			buf := make([]byte, 256<<10)
			for time.Now().Before(end) {
				k, err := resp.Body.Read(buf)
				total.Add(int64(k))
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	return float64(total.Load()) * 8 / time.Since(start).Seconds() / 1e6
}

// startRedirectHy2: an Xray Hysteria 2 server that, like startRedirectServer, sends
// reauthTarget:80 to the download server and reauthTarget:7 to the echo server.
func startRedirectHy2(phys string, ip netip.Addr, tcpPort, udpPort int) (*testServer, error) {
	port := freeUDPPort()
	dir := filepath.Join(*outDir, "server-hy2-redirect")
	_ = os.MkdirAll(dir, 0o755)
	cert, key := selfSigned(dir)
	pemBytes, _ := os.ReadFile(cert)
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, fmt.Errorf("no certificate")
	}
	leaf := sha256.Sum256(blk.Bytes)
	pass := "hy2-mtu-" + fmt.Sprint(time.Now().UnixNano()%100000)
	access := filepath.Join(dir, "access.log")
	allow := []any{map[string]any{"action": "allow", "ip": []string{ip.String()}}}
	stream := map[string]any{"network": "hysteria", "security": "tls",
		"tlsSettings":      map[string]any{"alpn": []string{"h3"}, "certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}},
		"hysteriaSettings": map[string]any{"version": 2}}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "info", "access": access, "error": filepath.Join(dir, "error.log")},
		"inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "hysteria",
			"settings": map[string]any{"version": 2, "users": []any{map[string]any{"auth": pass}}}, "streamSettings": stream}},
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
		return nil, err
	}
	atCleanup(func() { _ = cmd.Process.Kill(); out.Close() })
	time.Sleep(2 * time.Second)
	if !alive(uint32(cmd.Process.Pid)) {
		b, _ := os.ReadFile(filepath.Join(dir, "stdout.log"))
		return nil, fmt.Errorf("server exited: %s", oneLine(string(b)))
	}
	q := url.Values{"security": {"tls"}, "sni": {"luch.test"}, "pinSHA256": {hex.EncodeToString(leaf[:])}}
	link := fmt.Sprintf("hy2://%s@%s:%d?%s#%s", pass, ip, port, q.Encode(), url.PathEscape("Проверка Hysteria2 redirect"))
	return &testServer{cmd: cmd, log: access, link: link}, nil
}
