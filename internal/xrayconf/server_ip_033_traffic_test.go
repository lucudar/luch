package xrayconf

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
)

const ip033Host = "vpn.example.test"
const ip033DownloadHost = "download.example.test"
const ip033UUID = "11111111-1111-4111-8111-111111111111"

// Reserved .test names, a resolver that receives but never answers, generated
// CA/leaf certificates and localhost peers only. This is a functional dialing
// and TLS identity test, not a Windows TUN latency measurement.
func TestLocalServerIP033Traffic(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for pinned real-core IP dialing proof")
	}
	certs := ip033Certificates(t)
	ech, echKeys := ip033ECH(t, bin)
	for _, transport := range []string{"tcp", "ws", "grpc", "xhttp", "tcp-full", "tcp-pin", "tcp-vcn", "tcp-ech", "hy2-hop"} {
		for _, foreign := range []bool{false, true} {
			t.Run(transport+"/"+map[bool]string{false: "correct", true: "foreign-certificate"}[foreign], func(t *testing.T) {
				leaf, key := certs.cert, certs.key
				pair := certs.pair
				if foreign {
					leaf, key, pair = certs.foreignCert, certs.foreignKey, certs.foreignPair
				}
				port := freePort(t)
				network := strings.Split(transport, "-")[0]
				protocol := "vless"
				serverSettings := map[string]any{"decryption": "none", "users": []any{map[string]any{"id": ip033UUID}}}
				clientSettings := map[string]any{"address": ip033Host, "port": port, "id": ip033UUID, "encryption": "none"}
				serverTLS := map[string]any{"certificates": []any{map[string]any{"certificateFile": leaf, "keyFile": key}}}
				// No serverName: successful CA verification must still use
				// the ORIGINAL hostname, never the replacement loopback IP.
				clientTLS := map[string]any{"certificates": []any{map[string]any{"usage": "verify", "certificateFile": certs.ca}}}
				serverStream := map[string]any{"network": network, "security": "tls", "tlsSettings": serverTLS}
				clientStream := map[string]any{"network": network, "security": "tls", "tlsSettings": clientTLS}
				switch network {
				case "ws":
					serverStream["wsSettings"] = map[string]any{"path": "/own-ip/", "host": ip033Host}
					clientStream["wsSettings"] = map[string]any{"path": "/own-ip/"}
				case "grpc":
					serverTLS["alpn"] = []string{"h2"}
					serverStream["grpcSettings"] = map[string]any{"serviceName": "own-ip-service"}
					clientStream["grpcSettings"] = map[string]any{"serviceName": "own-ip-service"}
				case "xhttp":
					serverStream["xhttpSettings"] = map[string]any{"path": "/own-ip/", "host": ip033Host}
					clientStream["xhttpSettings"] = map[string]any{"path": "/own-ip/", "mode": "packet-up"}
				case "hy2":
					protocol, network = "hysteria", "hysteria"
					serverSettings = map[string]any{"version": 2, "users": []any{map[string]any{"auth": "own-ip-password"}}}
					clientSettings = map[string]any{"version": 2, "address": ip033Host, "port": port}
					serverStream["network"], clientStream["network"] = network, network
					serverStream["hysteriaSettings"] = map[string]any{"version": 2}
					clientStream["hysteriaSettings"] = map[string]any{"version": 2, "auth": "own-ip-password"}
					serverTLS["alpn"], clientTLS["alpn"] = []string{"h3"}, []string{"h3"}
				}
				switch transport {
				case "tcp-pin":
					delete(clientTLS, "certificates")
					clientTLS["pinnedPeerCertSha256"] = certs.pin
				case "tcp-vcn":
					clientTLS["serverName"] = "front.example.test"
					clientTLS["verifyPeerCertByName"] = ip033Host
				case "tcp-ech":
					clientTLS["echConfigList"] = ech
					serverTLS["echServerKeys"] = echKeys
				}
				stopServer := ip033StartServer(t, bin, protocol, port, serverSettings, serverStream)
				var authorityCalls *atomic.Int64
				if network == "grpc" {
					// The pinned gRPC server itself does not enforce
					// :authority. A real HTTP/2 reverse proxy records it.
					front, calls := ip033Front(t, certs, pair, ip033Host, "https://127.0.0.1:"+strconv.Itoa(port))
					authorityCalls = calls
					clientSettings["port"] = front.Listener.Addr().(*net.TCPAddr).Port
				}
				var relay *providerHopRelay
				if transport == "hy2-hop" {
					relay = newProviderHopRelay(t, port)
					clientSettings["port"] = relay.ports[0]
					clientStream["finalmask"] = map[string]any{"udp": []any{map[string]any{
						"type": "udphop", "settings": map[string]any{
							"mode": "intervalRemote", "interval": 5,
							"remotePorts": strconv.Itoa(relay.ports[0]) + "," + strconv.Itoa(relay.ports[1]),
						},
					}}}
				}
				out := map[string]any{"protocol": protocol, "settings": clientSettings, "streamSettings": clientStream}
				raw, _ := json.Marshal(out)
				input := ip033TrafficInput(t, raw)
				if transport == "tcp-full" {
					out["tag"] = "provider-main"
					input.Server.Outbound = nil
					input.Server.FullConfig, _ = json.Marshal(map[string]any{"outbounds": []any{
						out, map[string]any{"tag": "provider-unused", "protocol": "freedom", "settings": map[string]any{}},
					}})
				}
				input.ServerIP = "127.0.0.1"
				ip033Exercise(t, bin, input, !foreign, relay, stopServer)
				if !foreign && authorityCalls != nil && authorityCalls.Load() == 0 {
					t.Fatal("no HTTP/2 request with original gRPC authority was observed")
				}
				stopServer()
			})
		}
	}
}

// Control: the DNS sink is not a permissive resolver. Without a supplied IP,
// the unchanged domain dialing path cannot reach even our valid local peer.
func TestLocalServerIP033DeadDNSControl(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required")
	}
	raw := json.RawMessage(`{"protocol":"vless","settings":{"address":"vpn.example.test","port":443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none"},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{}}}`)
	ip033Exercise(t, bin, ip033TrafficInput(t, raw), false, nil)
}

func ip033TrafficInput(t *testing.T, raw json.RawMessage) Input {
	t.Helper()
	return Input{
		Server:   model.Server{Core: "xray", Protocol: "vless", Address: ip033Host, Port: 443, Outbound: raw},
		Settings: model.Settings{Mode: "proxy"}, HTTPPort: freePort(t), User: "local", Pass: "own-ip-proxy-password",
		Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Own IP fixture","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)},
	}
}

func ip033Exercise(t *testing.T, bin string, input Input, pass bool, relay *providerHopRelay, remoteStop ...func()) {
	t.Helper()
	payload := bytes.Repeat([]byte("own-ip33"), 69632) // 557056 bytes in each direction
	var requests atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(payload)+1)))
		if err != nil || !bytes.Equal(body, payload) {
			http.Error(w, "own payload mismatch", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer target.Close()
	dead, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	var queries atomic.Int64
	go func() {
		b := make([]byte, 4096)
		for {
			if _, _, err := dead.ReadFromUDP(b); err != nil {
				return
			}
			queries.Add(1) // Deliberately never answer.
		}
	}()
	config, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(config, &doc); err != nil {
		t.Fatal(err)
	}
	doc["dns"] = map[string]any{
		"servers":      []any{map[string]any{"address": "127.0.0.1", "port": dead.LocalAddr().(*net.UDPAddr).Port}},
		"disableCache": true, "disableFallback": true, "queryStrategy": "UseIPv4",
		"tag": "own-ip-dead-dns",
	}
	route := doc["routing"].(map[string]any)
	route["rules"] = append([]any{map[string]any{
		"type": "field", "inboundTag": []string{"own-ip-dead-dns"}, "outboundTag": "luch-direct",
	}}, route["rules"].([]any)...)
	doc["log"] = map[string]any{"loglevel": "debug"}
	// Exercise Xray's configured resolver for any remaining endpoint domain.
	// A literal transport destination does not need it at all.
	selected := doc["outbounds"].([]any)[0].(map[string]any)
	object(object(selected, "streamSettings"), "sockopt")["domainStrategy"] = "UseIP"
	config, _ = json.Marshal(doc)
	startTestCore(t, bin, config, "ip-client")
	ip033Wait(t, input.HTTPPort)
	proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(input.HTTPPort))
	proxy.User = url.UserPassword(input.User, input.Pass)
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	request := func() bool {
		response, err := client.Post(target.URL, "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(payload)+1)))
		return err == nil && response.StatusCode == http.StatusOK && bytes.Equal(body, payload)
	}
	if !pass {
		client.Timeout = time.Second
		for range 3 {
			if request() {
				t.Fatal("foreign trust or unresolved hostname carried protected traffic")
			}
		}
		if requests.Load() != 0 {
			t.Fatal("refused connection reached target")
		}
		if input.ServerIP == "" && queries.Load() == 0 {
			t.Fatal("dead-resolver control did not exercise the resolver")
		}
		t.Logf("3 refusals, target_requests=0 DNS_queries=%d", queries.Load())
		return
	}
	if !request() {
		t.Fatal("IP dialing failed exact upload/download with original certificate identity")
	}
	if relay != nil {
		start, deadline := time.Now(), time.Now().Add(90*time.Second)
		for time.Now().Before(deadline) {
			if time.Since(start) > 6*time.Second && relay.received[0].Load() > 0 && relay.received[1].Load() > 0 &&
				relay.replied[0].Load() > 0 && relay.replied[1].Load() > 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
			if !request() {
				t.Fatal("IP-bound Hysteria failed while changing remote ports")
			}
		}
		if relay.received[0].Load() == 0 || relay.received[1].Load() == 0 || relay.replied[0].Load() == 0 || relay.replied[1].Load() == 0 {
			t.Fatal("IP-bound traffic on both hopping ports was not proven")
		}
		t.Logf("both hopping ports carried request/response: rx=%d,%d tx=%d,%d", relay.received[0].Load(), relay.received[1].Load(), relay.replied[0].Load(), relay.replied[1].Load())
	}
	if queries.Load() != 0 {
		t.Fatalf("pre-resolved endpoint still queried DNS %d times", queries.Load())
	}
	t.Logf("exact upload=%d download=%d, DNS_queries=0", len(payload), len(payload))
	if len(remoteStop) != 0 {
		remoteStop[0]()
		before := requests.Load()
		client.Timeout = time.Second
		if request() || requests.Load() != before {
			t.Fatal("stopped-remote-server control bypassed VPN")
		}
	}
}

func ip033StartServer(t *testing.T, bin, protocol string, port int, settings, stream map[string]any) func() {
	t.Helper()
	data, _ := json.Marshal(map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings, "streamSettings": stream}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
			"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
		}}},
	})
	stop := startTestCore(t, bin, data, "ip-server")
	if stream["network"] != "hysteria" {
		ip033Wait(t, port)
	}
	return stop
}

func ip033Wait(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 50*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("own core listener did not start")
}

func ip033Front(t *testing.T, certs ip033CertSet, pair tls.Certificate, host, upstream string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	u, _ := url.Parse(upstream)
	proxy := httputil.NewSingleHostReverseProxy(u)
	ca, _ := os.ReadFile(certs.ca)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	proxy.Transport = &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: ip033Host, MinVersion: tls.VersionTLS12},
	}
	calls := &atomic.Int64{}
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || r.TLS == nil || r.TLS.ServerName != host {
			http.Error(w, "original authority or SNI lost", http.StatusMisdirectedRequest)
			return
		}
		calls.Add(1)
		proxy.ServeHTTP(w, r)
	}))
	front.EnableHTTP2 = true
	front.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	front.StartTLS()
	t.Cleanup(func() { front.Close(); proxy.Transport.(*http.Transport).CloseIdleConnections() })
	return front, calls
}

type ip033CertSet struct {
	ca, cert, key, foreignCert, foreignKey, pin string
	pair, foreignPair                           tls.Certificate
}

func ip033Certificates(t *testing.T) ip033CertSet {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey := newKey()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Own IP fixture CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	result := ip033CertSet{ca: write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))}
	for _, foreign := range []bool{false, true} {
		key := newKey()
		names := []string{ip033Host, ip033DownloadHost, "public.example.test"}
		if foreign {
			names = []string{"foreign.example.test"}
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(map[bool]int64{false: 2, true: 3}[foreign]), DNSNames: names,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		private, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		certPath, keyPath := write("chain.pem", certPEM), write("key.pem", keyPEM)
		if foreign {
			result.foreignCert, result.foreignKey, result.foreignPair = certPath, keyPath, pair
		} else {
			digest := sha256.Sum256(der)
			result.cert, result.key, result.pair, result.pin = certPath, keyPath, pair, hex.EncodeToString(digest[:])
		}
	}
	return result
}

func ip033ECH(t *testing.T, bin string) (string, string) {
	t.Helper()
	out, err := exec.Command(bin, "tls", "ech", "--serverName", "public.example.test").Output()
	if err != nil {
		t.Fatal("official ECH generator failed")
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 4 {
		t.Fatal("unexpected official ECH generator output")
	}
	return strings.TrimSpace(lines[1]), strings.TrimSpace(lines[3])
}
