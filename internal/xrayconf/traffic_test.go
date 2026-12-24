package xrayconf

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
	"strings"
	"sync"
	"testing"
	"time"

	"luch/internal/links"
	"luch/internal/model"
)

// This is a real local interoperability check, opt-in so ordinary unit tests
// neither download binaries nor require privileged networking. Every key and
// server is created by the test; no external VPN subscriptions are used.
func TestLocalTransportTraffic(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	payload := bytes.Repeat([]byte("luch-local-traffic-test\n"), 16384)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer target.Close()
	dir := t.TempDir()
	certPath, keyPath, tlsCert := testCertificate(t, dir)
	// REALITY's TLS handshake target is ours too, not a public third-party site.
	handshake := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	handshake.EnableHTTP2 = true
	handshake.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS13}
	handshake.StartTLS()
	defer handshake.Close()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
	priv := base64.RawURLEncoding.EncodeToString(private.Bytes())
	const id = "11111111-1111-4111-8111-111111111111"
	for _, transport := range []string{"reality", "xhttp", "ws-tls", "hysteria2", "hysteria2-security", "hysteria2-fp", "hysteria2-fm", "hysteria2-provider"} {
		t.Run(transport, func(t *testing.T) {
			port := freePort(t)
			tlsSettings := map[string]any{"certificates": []any{map[string]any{"certificateFile": certPath, "keyFile": keyPath}}}
			stream := map[string]any{"network": "raw", "security": "tls", "tlsSettings": tlsSettings}
			serverSettings := map[string]any{"decryption": "none", "users": []any{map[string]any{"id": id}}}
			protocol := "vless"
			link := ""
			switch transport {
			case "reality":
				serverSettings["users"] = []any{map[string]any{"id": id, "flow": "xtls-rprx-vision"}}
				stream = map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{
					"target": handshake.Listener.Addr().String(), "serverNames": []string{"localhost"},
					"privateKey": priv, "shortIds": []string{"aabbccdd"},
				}}
				link = "vless://" + id + "@127.0.0.1:" + strconv.Itoa(port) + "?security=reality&type=tcp&sni=localhost&fp=chrome&pbk=" + pub + "&sid=aabbccdd&flow=xtls-rprx-vision#LocalReality"
			case "xhttp":
				stream["network"] = "xhttp"
				stream["xhttpSettings"] = map[string]any{"path": "/local-xhttp", "mode": "auto"}
				link = "vless://" + id + "@127.0.0.1:" + strconv.Itoa(port) + "?security=tls&type=xhttp&sni=localhost&path=%2Flocal-xhttp#LocalXHTTP"
			case "ws-tls":
				stream["network"] = "ws"
				stream["wsSettings"] = map[string]any{"path": "/local-ws"}
				link = "vless://" + id + "@127.0.0.1:" + strconv.Itoa(port) + "?security=tls&type=ws&sni=localhost&path=%2Flocal-ws#LocalWS"
			case "hysteria2", "hysteria2-security", "hysteria2-fp", "hysteria2-fm", "hysteria2-provider":
				protocol = "hysteria"
				serverSettings = map[string]any{"version": 2, "users": []any{map[string]any{"auth": "local-test-password"}}}
				stream["network"] = "hysteria"
				stream["hysteriaSettings"] = map[string]any{"version": 2}
				tlsSettings["alpn"] = []string{"h3"}
				q := url.Values{"sni": {"localhost"}}
				if strings.HasSuffix(transport, "-security") || strings.HasSuffix(transport, "-provider") {
					q.Set("security", "tls")
				}
				if strings.HasSuffix(transport, "-fp") || strings.HasSuffix(transport, "-provider") {
					q.Set("fp", "chrome")
				}
				if strings.HasSuffix(transport, "-fm") || strings.HasSuffix(transport, "-provider") {
					salamander := map[string]any{"type": "salamander", "settings": map[string]any{"password": "own-local-mask-password"}}
					stream["finalmask"] = map[string]any{"udp": []any{salamander}}
					fm, _ := json.Marshal(map[string]any{"udp": []any{
						salamander,
						map[string]any{"type": "udphop", "settings": map[string]any{"mode": "intervalRemote", "interval": 5, "remotePorts": strconv.Itoa(port)}},
					}})
					q.Set("fm", string(fm))
					q.Set("obfs", "salamander")
					q.Set("obfs-password", "own-local-mask-password")
				}
				link = "hy2://local-test-password@127.0.0.1:" + strconv.Itoa(port) + "/?" + q.Encode() + "#LocalHY2"
			}
			config := map[string]any{
				"log":      map[string]any{"loglevel": "warning"},
				"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": serverSettings, "streamSettings": stream}},
				"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
					// v26.12.22 safely blocks private targets on server inbounds
					// by default; this fixture only permits its own loopback.
					"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
				}}},
			}
			serverData, _ := json.Marshal(config)
			stopServer := startTestCore(t, bin, serverData, "server")
			servers, err := links.Parse(link)
			if err != nil || len(servers) != 1 {
				t.Fatalf("parse: %v (%d servers)", err, len(servers))
			}
			server := servers[0]
			if server.Unsupported != "" {
				t.Fatal(server.Unsupported)
			}
			if transport != "reality" {
				// Verify the generated local CA instead of allowInsecure.
				var out map[string]any
				if json.Unmarshal(server.Outbound, &out) != nil {
					t.Fatal("invalid parsed outbound")
				}
				object(object(out, "streamSettings"), "tlsSettings")["certificates"] = []any{map[string]any{"usage": "verify", "certificateFile": certPath}}
				server.Outbound, _ = json.Marshal(out)
			}
			httpPort := freePort(t)
			clientConfig, err := Build(Input{
				Server: server, Settings: model.Settings{Mode: "proxy"}, HTTPPort: httpPort,
				User: "local", Pass: "local-test-proxy-password",
				Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Proxy everything in local test","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)},
			})
			if err != nil {
				t.Fatal(err)
			}
			startTestCore(t, bin, clientConfig, "client")
			proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(httpPort))
			proxy.User = url.UserPassword("local", "local-test-proxy-password")
			tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
			var got []byte
			var last error
			deadline := time.Now().Add(20 * time.Second)
			for time.Now().Before(deadline) {
				response, e := client.Get(target.URL)
				if e == nil {
					got, e = io.ReadAll(io.LimitReader(response.Body, int64(len(payload)+1)))
					response.Body.Close()
					if e == nil && response.StatusCode == http.StatusOK && bytes.Equal(got, payload) {
						last = nil
						break
					}
					if e == nil {
						e = io.ErrUnexpectedEOF
					}
				}
				last = e
				time.Sleep(50 * time.Millisecond)
			}
			if last != nil || !bytes.Equal(got, payload) {
				t.Fatalf("traffic failed: %v, bytes %d", last, len(got))
			}
			t.Logf("%s: validated server+client, transferred %d verified bytes through parsed link + Build", transport, len(got))
			// Negative control: do not accept accidentally bypassing the VPN
			// just because the target is on loopback in this local fixture.
			stopServer()
			client.Timeout = time.Second
			if response, e := client.Get(target.URL); e == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					t.Fatal("traffic bypassed stopped VPN server")
				}
			}
		})
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return port
}

func startTestCore(t *testing.T, bin string, config []byte, name string) func() {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name+".json")
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	validate, err := exec.Command(bin, "run", "-test", "-config", path).CombinedOutput()
	if err != nil {
		t.Fatalf("%s config validation: %v\n%s", name, err, validate)
	}
	log, err := os.Create(filepath.Join(dir, name+".log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-config", path)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = log.Close()
			if t.Failed() {
				b, _ := os.ReadFile(log.Name())
				t.Logf("%s output:\n%s", name, b)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func testCertificate(t *testing.T, dir string) (string, string, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPath, keyPath := filepath.Join(dir, "local-cert.pem"), filepath.Join(dir, "local-key.pem")
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, cert
}
