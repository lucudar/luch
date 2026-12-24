package singconf

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"luch/internal/links"
	"luch/internal/model"
	"luch/internal/xrayconf"
)

// Opt-in Linux interoperability proof against official sing-box v1.14.11 and
// Xray v26.12.22. No downloads, public VPNs, privileged networking or TUN are
// involved. All servers, certificate authorities and credentials are our own.
func TestLocalBridgeTraffic(t *testing.T) {
	runLocalBridgeTraffic(t, []string{"tuic", "anytls", "hysteria2"})
}

// HY1 is deliberately gated as unsupported pending this complete regression.
// It fails on this worker with BOTH sing-box and official legacy Hysteria
// client/server pairs; shrinking the payload/datagram must not turn it green.
func TestLocalHY1TrafficDiagnostic(t *testing.T) {
	if os.Getenv("HYSTERIA1_DIAGNOSTIC") == "" {
		t.Skip("known HY1 large-transfer/UDP blocker; set HYSTERIA1_DIAGNOSTIC=1 to reproduce")
	}
	runLocalBridgeTraffic(t, []string{"hysteria"})
}

func runLocalBridgeTraffic(t *testing.T, protocols []string) {
	sb, xr := os.Getenv("SINGBOX_BIN"), os.Getenv("XRAY_BIN")
	if sb == "" || xr == "" {
		t.Skip("set SINGBOX_BIN and XRAY_BIN for real local traffic tests")
	}
	for _, c := range []struct{ bin, arg, want string }{{sb, "version", "1.14.11"}, {xr, "version", "26.12.22"}} {
		out, err := exec.Command(c.bin, c.arg).CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte(c.want)) {
			t.Fatalf("expected official core version %s: %v %s", c.want, err, out)
		}
	}
	payload := bytes.Repeat([]byte("luch-authenticated-singbox-bridge\n"), 16384)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			got, e := io.ReadAll(io.LimitReader(r.Body, int64(len(payload)+1)))
			if e != nil || !bytes.Equal(got, payload) {
				http.Error(w, "upload mismatch", http.StatusBadRequest)
				return
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))
	defer target.Close()
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := echo.ReadFrom(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], a)
		}
	}()
	cert, key, pin := bridgeCertificate(t)
	const password = "own-local-vpn-password"
	const uuid = "11111111-1111-4111-8111-111111111111"
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			port := bridgeFreePort(t)
			tlsServer := map[string]any{"enabled": true, "certificate_path": cert, "key_path": key}
			inbound := map[string]any{"type": protocol, "listen": "127.0.0.1", "listen_port": port, "tls": tlsServer}
			q := url.Values{"sni": {"localhost"}}
			link := ""
			switch protocol {
			case "hysteria":
				inbound["up_mbps"], inbound["down_mbps"] = 20, 50
				inbound["users"] = []any{map[string]any{"auth_str": password}}
				q.Set("auth", password)
				q.Set("upmbps", "20")
				q.Set("downmbps", "50")
				link = "hysteria://127.0.0.1:" + strconv.Itoa(port) + "?" + q.Encode()
			case "tuic":
				tlsServer["alpn"] = []string{"h3"}
				inbound["users"] = []any{map[string]any{"uuid": uuid, "password": password}}
				q.Set("alpn", "h3")
				q.Set("congestion_control", "cubic")
				link = "tuic://" + uuid + ":" + password + "@127.0.0.1:" + strconv.Itoa(port) + "?" + q.Encode()
			case "anytls":
				inbound["users"] = []any{map[string]any{"password": password}}
				link = "anytls://" + password + "@127.0.0.1:" + strconv.Itoa(port) + "?" + q.Encode()
			case "hysteria2":
				tlsServer["alpn"] = []string{"h3"}
				inbound["users"] = []any{map[string]any{"password": password}}
				inbound["obfs"] = map[string]any{"type": "salamander", "password": "own-obfuscation-password"}
				q.Set("obfs", "salamander")
				q.Set("obfs-password", "own-obfuscation-password")
				q.Set("alpn", "h3")
				link = "hy2://" + password + "@127.0.0.1:" + strconv.Itoa(port) + "?" + q.Encode()
			}
			serverConfig := bridgeJSON(t, map[string]any{"log": map[string]any{"level": "warn"}, "inbounds": []any{inbound}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}})
			stopVPN := bridgeStartCore(t, sb, false, serverConfig, "vpn-server")
			parsed, e := links.Parse(link)
			if e != nil || len(parsed) != 1 {
				t.Fatalf("parse %s: %v (%d)", protocol, e, len(parsed))
			}
			server := parsed[0]
			if protocol == "hysteria" && os.Getenv("HYSTERIA1_DIAGNOSTIC") != "" {
				// Only this explicit failing diagnostic bypasses the temporary
				// product Unsupported gate; never substitute a smaller test.
				server.Unsupported = ""
			}
			if server.Unsupported != "" {
				t.Fatalf("parsed URI unsupported: %s", server.Unsupported)
			}
			if protocol == "hysteria2" {
				// Production chooses Xray for salamander. This separately
				// checks the optional sing-box adapter's HY2 compatibility;
				// HY1/TUIC/AnyTLS above always use the parsed native outbound.
				server.Core = model.CoreSingbox
				server.SingBox = bridgeJSON(t, map[string]any{"type": "hysteria2", "server": server.Address, "server_port": server.Port, "password": password, "obfs": map[string]any{"type": "salamander", "password": "own-obfuscation-password"}, "tls": map[string]any{"enabled": true, "server_name": "localhost", "alpn": []string{"h3"}}})
			}
			if server.Unsupported != "" || server.Core != model.CoreSingbox {
				t.Fatalf("expected supported singbox parsed link: core=%s reason=%s", server.Core, server.Unsupported)
			}
			// Only fixture trust is injected. Preserve the actual parsed outbound,
			// including its credentials, obfuscation, transport and SNI.
			var out map[string]any
			if e = json.Unmarshal(server.SingBox, &out); e != nil {
				t.Fatal(e)
			}
			tlsClient, ok := out["tls"].(map[string]any)
			if !ok {
				t.Fatal("parsed outbound lacks TLS")
			}
			if insecure, _ := tlsClient["insecure"].(bool); insecure {
				t.Fatal("fixture must verify TLS")
			}
			certPEM, err := os.ReadFile(cert)
			if err != nil {
				t.Fatal(err)
			}
			_, caPEM := pem.Decode(certPEM)
			if len(caPEM) == 0 {
				t.Fatal("fixture CA missing")
			}
			tlsClient["certificate"] = []string{string(caPEM)}
			server.SingBox = bridgeJSON(t, out)
			const user = "local-bridge-user"
			const pass = "local-bridge-password"
			bridgePort := bridgeFreePort(t)
			cfg, e := Build(Input{Server: server, SocksPort: bridgePort, User: user, Pass: pass, Settings: model.Settings{Mode: "proxy"}})
			if e != nil {
				t.Fatal(e)
			}
			bridgeStartCore(t, sb, false, cfg, "singbox-client")
			bridgeWaitTCP(t, bridgePort)
			// Both empty and wrong credentials must fail before a CONNECT/UDP request.
			for _, credentials := range [][2]string{{"", ""}, {user, "incorrect"}} {
				c, e := bridgeSOCKS(bridgePort, credentials[0], credentials[1])
				if e == nil {
					c.Close()
					t.Fatal("SOCKS accepted missing/wrong credentials")
				}
			}
			proxyServer, e := Bridge(server, bridgePort, user, pass)
			if e != nil {
				t.Fatal(e)
			}
			socksPort, httpPort := bridgeFreePort(t), bridgeFreePort(t)
			mainCfg, e := xrayconf.Build(xrayconf.Input{Server: proxyServer, SocksPort: socksPort, HTTPPort: httpPort, User: user, Pass: pass, Settings: model.Settings{Mode: "proxy"}, Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Own local traffic must cross VPN","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)}})
			if e != nil {
				t.Fatal(e)
			}
			bridgeStartCore(t, xr, true, mainCfg, "xray-main")
			proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(httpPort))
			proxyURL.User = url.UserPassword(user, pass)
			tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			var last error
			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				last = bridgeUploadDownload(client, target.URL, payload)
				if last == nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if last != nil {
				t.Fatalf("Xray -> authenticated sing-box -> %s TCP: %v", protocol, last)
			}
			// Exercise UDP ASSOCIATE at sing-box directly, then through the real Xray
			// SOCKS outbound bridge. Keep the TCP association alive for each datagram.
			for _, p := range []int{bridgePort, socksPort} {
				udpPayload := bytes.Repeat([]byte("own-udp-echo-over-"+protocol), 128)[:1232]
				if e = bridgeUDP(p, user, pass, echo.LocalAddr().(*net.UDPAddr), udpPayload); e != nil {
					t.Fatalf("UDP via SOCKS port %d: %v", p, e)
				}
			}
			t.Logf("%s: checked both core configs, CA verified, %d exact TCP bytes each direction and 1232-byte UDP echo through Xray -> authenticated sing-box bridge", protocol, len(payload))
			// CA mode must reject a valid chain for the wrong hostname.
			originalName := tlsClient["server_name"]
			tlsClient["server_name"] = "wrong.localhost"
			server.SingBox = bridgeJSON(t, out)
			badNamePort := bridgeFreePort(t)
			badNameCfg, e := Build(Input{Server: server, SocksPort: badNamePort, User: user, Pass: pass, Settings: model.Settings{Mode: "proxy"}})
			if e != nil {
				t.Fatal(e)
			}
			bridgeStartCore(t, sb, false, badNameCfg, "wrong-name-client")
			bridgeWaitTCP(t, badNamePort)
			if e = bridgeTCPFetch(badNamePort, user, pass, target.URL, payload); e == nil {
				t.Fatal("CA verification accepted wrong hostname")
			}
			tlsClient["server_name"] = originalName
			// Pinned v1.14.11 treats CA verification and SPKI pins as mutually
			// exclusive trust modes. Prove the correct pin first, then reject
			// an incorrect pin against the very same live server.
			delete(tlsClient, "certificate")
			tlsClient["certificate_public_key_sha256"] = []string{pin}
			server.SingBox = bridgeJSON(t, out)
			pinPort := bridgeFreePort(t)
			pinCfg, e := Build(Input{Server: server, SocksPort: pinPort, User: user, Pass: pass, Settings: model.Settings{Mode: "proxy"}})
			if e != nil {
				t.Fatal(e)
			}
			bridgeStartCore(t, sb, false, pinCfg, "correct-pin-client")
			bridgeWaitTCP(t, pinPort)
			if e = bridgeTCPFetch(pinPort, user, pass, target.URL, payload); e != nil {
				t.Fatalf("correct SPKI pin failed: %v", e)
			}
			// Wrong SPKI must not deliver application data.
			tlsClient["certificate_public_key_sha256"] = []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}
			server.SingBox = bridgeJSON(t, out)
			wrongPort := bridgeFreePort(t)
			wrongCfg, e := Build(Input{Server: server, SocksPort: wrongPort, User: user, Pass: pass, Settings: model.Settings{Mode: "proxy"}})
			if e != nil {
				t.Fatal(e)
			}
			bridgeStartCore(t, sb, false, wrongCfg, "wrong-pin-client")
			bridgeWaitTCP(t, wrongPort)
			if e = bridgeTCPFetch(wrongPort, user, pass, target.URL, payload); e == nil {
				t.Fatal("wrong SPKI pin delivered verified payload")
			}
			stopVPN()
			client.Timeout = time.Second
			if e = bridgeFetch(client, target.URL, payload); e == nil {
				t.Fatal("TCP bypassed stopped VPN server")
			}
			if e = bridgeUDP(socksPort, user, pass, echo.LocalAddr().(*net.UDPAddr), []byte("stopped-server-negative")); e == nil {
				t.Fatal("UDP bypassed stopped VPN server")
			}
			t.Log("wrong-hostname and wrong-pin rejection; stopped-VPN TCP/UDP negative controls passed")
		})
	}
}

func bridgeJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func bridgeFreePort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func bridgeWaitTCP(t *testing.T, p int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 100*time.Millisecond)
		if e == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("local core listener did not start")
}
func bridgeStartCore(t *testing.T, bin string, xray bool, cfg []byte, name string) func() {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name+".json")
	if e := os.WriteFile(path, cfg, 0600); e != nil {
		t.Fatal(e)
	}
	check, run := []string{"check", "-c", path}, []string{"run", "-c", path}
	if xray {
		check = []string{"run", "-test", "-config", path}
		run = []string{"run", "-config", path}
	}
	if out, e := exec.Command(bin, check...).CombinedOutput(); e != nil {
		t.Fatalf("%s validation: %v\n%s", name, e, out)
	}
	log, e := os.Create(filepath.Join(dir, name+".log"))
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(bin, run...)
	cmd.Stdout, cmd.Stderr = log, log
	if e = cmd.Start(); e != nil {
		log.Close()
		t.Fatal(e)
	}
	var once sync.Once
	stop := func() { once.Do(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() }) }
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			b, _ := os.ReadFile(log.Name())
			t.Logf("%s log:\n%s", name, b)
		}
	})
	return stop
}
func bridgeFetch(c *http.Client, target string, want []byte) error {
	r, e := c.Get(target)
	if e != nil {
		return e
	}
	defer r.Body.Close()
	got, e := io.ReadAll(io.LimitReader(r.Body, int64(len(want)+1)))
	if e != nil {
		return e
	}
	if r.StatusCode != 200 || !bytes.Equal(got, want) {
		return fmt.Errorf("payload mismatch: status=%d bytes=%d", r.StatusCode, len(got))
	}
	return nil
}

// Minimal RFC1928/RFC1929 fixture client; no dependency on a production dialer.
func bridgeSOCKS(port int, user, pass string) (net.Conn, error) {
	c, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	method := byte(2)
	if user == "" {
		method = 0
	}
	if _, e = c.Write([]byte{5, 1, method}); e != nil {
		return nil, e
	}
	b := make([]byte, 2)
	if _, e = io.ReadFull(c, b); e != nil {
		return nil, e
	}
	if b[0] != 5 || b[1] != method {
		return nil, fmt.Errorf("SOCKS authentication method rejected")
	}
	if method == 2 {
		auth := append([]byte{1, byte(len(user))}, []byte(user)...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, []byte(pass)...)
		if _, e = c.Write(auth); e != nil {
			return nil, e
		}
		if _, e = io.ReadFull(c, b); e != nil {
			return nil, e
		}
		if b[0] != 1 || b[1] != 0 {
			return nil, fmt.Errorf("SOCKS password rejected")
		}
	}
	ok = true
	return c, nil
}
func bridgeSOCKSRequest(c net.Conn, command byte, host string, port int) (string, int, error) {
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return "", 0, fmt.Errorf("fixture requires IPv4")
	}
	req := append([]byte{5, command, 0, 1}, ip...)
	req = append(req, byte(port>>8), byte(port))
	if _, e := c.Write(req); e != nil {
		return "", 0, e
	}
	header := make([]byte, 4)
	if _, e := io.ReadFull(c, header); e != nil {
		return "", 0, e
	}
	if header[0] != 5 || header[1] != 0 {
		return "", 0, fmt.Errorf("SOCKS command %d rejected: %d", command, header[1])
	}
	size := 4
	switch header[3] {
	case 1:
	case 4:
		size = 16
	default:
		return "", 0, fmt.Errorf("unexpected SOCKS bound address family")
	}
	tail := make([]byte, size+2)
	if _, e := io.ReadFull(c, tail); e != nil {
		return "", 0, e
	}
	return net.IP(tail[:size]).String(), int(binary.BigEndian.Uint16(tail[size:])), nil
}
func bridgeUDP(port int, user, pass string, target *net.UDPAddr, payload []byte) error {
	c, e := bridgeSOCKS(port, user, pass)
	if e != nil {
		return e
	}
	defer c.Close()
	host, p, e := bridgeSOCKSRequest(c, 3, "0.0.0.0", 0)
	if e != nil {
		return e
	}
	if host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	udp, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(host), Port: p})
	if e != nil {
		return e
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(2 * time.Second))
	request := append([]byte{0, 0, 0, 1}, target.IP.To4()...)
	request = append(request, byte(target.Port>>8), byte(target.Port))
	request = append(request, payload...)
	if _, e = udp.Write(request); e != nil {
		return e
	}
	reply := make([]byte, 65535)
	n, e := udp.Read(reply)
	if e != nil {
		return e
	}
	if n < 10 || !bytes.Equal(reply[:4], []byte{0, 0, 0, 1}) || !bytes.Equal(reply[4:8], target.IP.To4()) || int(binary.BigEndian.Uint16(reply[8:10])) != target.Port || !bytes.Equal(reply[10:n], payload) {
		return fmt.Errorf("SOCKS UDP echo mismatch (%d bytes)", n)
	}
	return nil
}
func bridgeTCPFetch(port int, user, pass, target string, want []byte) error {
	u, e := url.Parse(target)
	if e != nil {
		return e
	}
	host, p, e := net.SplitHostPort(u.Host)
	if e != nil {
		return e
	}
	n, _ := strconv.Atoi(p)
	c, e := bridgeSOCKS(port, user, pass)
	if e != nil {
		return e
	}
	defer c.Close()
	if _, _, e = bridgeSOCKSRequest(c, 1, host, n); e != nil {
		return e
	}
	if _, e = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.Host); e != nil {
		return e
	}
	response, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		return e
	}
	defer response.Body.Close()
	b, e := io.ReadAll(io.LimitReader(response.Body, int64(len(want)+1)))
	if e != nil {
		return e
	}
	if response.StatusCode != 200 || !bytes.Equal(b, want) {
		return fmt.Errorf("payload not delivered")
	}

	return nil
}
func bridgeCertificate(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Own local test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalECPrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	certPath, keyPath := filepath.Join(dir, "certificate.pem"), filepath.Join(dir, "key.pem")
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	if e = os.WriteFile(certPath, chain, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	return certPath, keyPath, base64.StdEncoding.EncodeToString(hash[:])
}

func bridgeUploadDownload(c *http.Client, target string, want []byte) error {
	response, e := c.Post(target, "application/octet-stream", bytes.NewReader(want))
	if e != nil {
		return e
	}
	defer response.Body.Close()
	got, e := io.ReadAll(io.LimitReader(response.Body, int64(len(want)+1)))
	if e != nil {
		return fmt.Errorf("download %d bytes: %w", len(got), e)
	}
	if response.StatusCode != http.StatusOK || !bytes.Equal(got, want) {
		return fmt.Errorf("bidirectional payload mismatch: status=%d bytes=%d", response.StatusCode, len(got))
	}
	return nil
}
