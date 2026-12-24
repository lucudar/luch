package links_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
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
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/xrayconf"
)

// Functional interoperability/trust tests only. All credentials, certificates,
// ECH configs, ML-DSA keys, handshake peers and HTTP targets are our fixtures.
func TestLocalPanelTLS033(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for pinned real-core local traffic")
	}
	cert, key, pair, der := panelTrafficCertificate(t, false)
	leaf := sha256.Sum256(der)
	spki := sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)
	pin := hex.EncodeToString(leaf[:])
	foreign := sha256.Sum256([]byte("own foreign certificate fixture"))
	foreignPin := hex.EncodeToString(foreign[:])
	ech, echKeys := panelECHKeys(t, bin)
	foreignECH, _ := panelECHKeys(t, bin)
	for _, protocol := range []string{"vless", "trojan"} {
		for _, tc := range []struct {
			name                string
			q                   url.Values
			ca, serverECH, pass bool
		}{
			{"ordinary-ca-control", url.Values{}, true, false, true},
			{"pcs", url.Values{"pcs": {pin}}, false, false, true},
			{"pcs-insecure", url.Values{"pcs": {pin}, "insecure": {"true"}}, false, false, true},
			{"pcs-foreign", url.Values{"pcs": {foreignPin}}, false, false, false},
			{"pcs-foreign-insecure", url.Values{"pcs": {foreignPin}, "insecure": {"true"}}, false, false, false},
			{"spki-is-not-leaf", url.Values{"pcs": {hex.EncodeToString(spki[:])}}, false, false, false},
			{"pcs-list", url.Values{"pcs": {foreignPin + "," + pin}}, false, false, true},
			{"vcn-ca", url.Values{"vcn": {"localhost"}, "sni": {"public-name.test"}}, true, false, true},
			{"vcn-list-ca", url.Values{"vcn": {"foreign.test,localhost"}}, true, false, true},
			{"vcn-insecure-ca", url.Values{"vcn": {"localhost"}, "insecure": {"true"}}, true, false, true},
			{"vcn-foreign-ca", url.Values{"vcn": {"foreign.test"}}, true, false, false},
			{"vcn-foreign-insecure-ca", url.Values{"vcn": {"foreign.test"}, "allowInsecure": {"true"}}, true, false, false},
			{"vcn-untrusted-ca", url.Values{"vcn": {"localhost"}}, false, false, false},
			{"ech-go", url.Values{"ech": {ech}}, true, true, true},
			{"ech-chrome", url.Values{"ech": {ech}, "fp": {"chrome"}}, true, true, true},
			{"ech-pcs", url.Values{"ech": {ech}, "pcs": {pin}}, false, true, true},
			{"ech-pcs-insecure", url.Values{"ech": {ech}, "pcs": {pin}, "insecure": {"true"}}, false, true, true},
			{"ech-pcs-foreign", url.Values{"ech": {ech}, "pcs": {foreignPin}}, false, true, false},
			{"ech-pcs-foreign-insecure", url.Values{"ech": {ech}, "pcs": {foreignPin}, "insecure": {"true"}}, false, true, false},
			{"ech-pcs-no-plaintext-fallback", url.Values{"ech": {ech}, "pcs": {pin}}, true, false, false},
			{"ech-vcn-ca", url.Values{"ech": {ech}, "vcn": {"localhost"}}, true, true, true},
			{"ech-vcn-insecure-ca", url.Values{"ech": {ech}, "vcn": {"localhost"}, "insecure": {"true"}}, true, true, true},
			{"ech-vcn-foreign-ca", url.Values{"ech": {ech}, "vcn": {"foreign.test"}}, true, true, false},
			{"ech-vcn-foreign-insecure-ca", url.Values{"ech": {ech}, "vcn": {"foreign.test"}, "insecure": {"true"}}, true, true, false},
			{"ech-vcn-no-plaintext-fallback", url.Values{"ech": {ech}, "vcn": {"localhost"}}, true, false, false},
			{"ech-foreign-config", url.Values{"ech": {foreignECH}}, true, true, false},
			{"ech-no-plaintext-fallback", url.Values{"ech": {ech}}, true, false, false},
			{"ech-foreign-identity", url.Values{"ech": {ech}, "sni": {"foreign.test"}}, true, true, false},
			{"ech-untrusted-ca", url.Values{"ech": {ech}}, false, true, false},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				port := tailPort(t, "tcp")
				tlsSettings := map[string]any{"certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}}
				if tc.serverECH {
					tlsSettings["echServerKeys"] = echKeys
				}
				panelStartServer(t, bin, protocol, port, map[string]any{"network": "tcp", "security": "tls", "tlsSettings": tlsSettings})
				q := tc.q
				q.Set("security", "tls")
				if q.Get("sni") == "" {
					q.Set("sni", "localhost")
				}
				panelExercise(t, bin, protocol, port, q, cert, tc.ca, tc.pass)
			})
		}
	}
}

func TestLocalPanelRealityPQV033(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for pinned real-core local traffic")
	}
	_, _, pair, _ := panelTrafficCertificate(t, true)
	handshake := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	handshake.EnableHTTP2 = true
	handshake.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	handshake.StartTLS()
	defer handshake.Close()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed, verify := panelMLDSAKeys(t, bin)
	_, foreignVerify := panelMLDSAKeys(t, bin)
	for _, protocol := range []string{"vless", "trojan"} {
		for _, tc := range []struct {
			name, pqv string
			pass      bool
		}{
			{"matching-signature-key", verify, true},
			{"foreign-signature-key", foreignVerify, false},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				port := tailPort(t, "tcp")
				panelStartServer(t, bin, protocol, port, map[string]any{
					"network": "tcp", "security": "reality", "realitySettings": map[string]any{
						"target": handshake.Listener.Addr().String(), "serverNames": []string{"localhost"},
						"privateKey": base64.RawURLEncoding.EncodeToString(private.Bytes()), "shortIds": []string{"aabbccdd"},
						"mldsa65Seed": seed,
					},
				})
				q := url.Values{
					"security": {"reality"}, "sni": {"localhost"}, "fp": {"chrome"}, "sid": {"aabbccdd"},
					"pbk": {base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())}, "pqv": {tc.pqv},
				}
				if protocol == "vless" {
					q.Set("flow", "xtls-rprx-vision")
				}
				panelExercise(t, bin, protocol, port, q, "", false, tc.pass)
			})
		}
	}
}

func panelStartServer(t *testing.T, bin, protocol string, port int, stream map[string]any) {
	t.Helper()
	settings := map[string]any{"users": []any{map[string]any{"password": "own-panel-password"}}}
	if protocol == "vless" {
		user := map[string]any{"id": uuid}
		if stream["security"] == "reality" {
			user["flow"] = "xtls-rprx-vision"
		}
		settings = map[string]any{"decryption": "none", "users": []any{user}}
	}
	tailStartCore(t, bin, "xray", map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings, "streamSettings": stream}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
			"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
		}}},
	}, "panel-server")
	tailWaitListener(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

func panelExercise(t *testing.T, bin, protocol string, port int, q url.Values, ca string, trustCA, pass bool) {
	t.Helper()
	raw := strings.Replace(panelURI(protocol, q), "@127.0.0.1:443?", "@127.0.0.1:"+strconv.Itoa(port)+"?", 1)
	server := one(t, raw)
	if server.Unsupported != "" || server.Core != "xray" || len(server.SingBox) != 0 {
		t.Fatalf("URI trust controls rejected or moved cores: %s", server.Unsupported)
	}
	if trustCA {
		out := object(t, server.Outbound)
		out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["certificates"] = []any{map[string]any{"usage": "verify", "certificateFile": ca}}
		server.Outbound, _ = json.Marshal(out)
	}
	httpPort := tailPort(t, "tcp")
	config, err := xrayconf.Build(xrayconf.Input{
		Server: server, Settings: model.Settings{Mode: "proxy"}, HTTPPort: httpPort,
		User: "local", Pass: "own-panel-proxy-password",
		Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Own panel fixture","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	tailStartCore(t, bin, "xray", object(t, config), "panel-client")
	tailWaitListener(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)))
	payload := bytes.Repeat([]byte{0, 1, 2, 3, 251, 252, 253, 254}, 69632)
	var requests atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(payload)+1)))
		if err != nil || r.Method != http.MethodPost || !bytes.Equal(body, payload) {
			http.Error(w, "own fixture upload mismatch", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))
	defer target.Close()
	proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(httpPort))
	proxy.User = url.UserPassword("local", "own-panel-proxy-password")
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 1500 * time.Millisecond}
	get := func() bool {
		response, err := client.Post(target.URL, "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(payload)+1)))
		return err == nil && response.StatusCode == http.StatusOK && bytes.Equal(body, payload)
	}
	if pass {
		if !get() {
			t.Fatal("required real-local authenticated transfer failed")
		}
		if requests.Load() != 1 {
			t.Fatal("unexpected target request count")
		}
		t.Logf("authenticated upload=%d download=%d target_requests=%d", len(payload), len(payload), requests.Load())
	} else {
		for i := 0; i < 3; i++ {
			if get() {
				t.Fatal("foreign trust constraint unexpectedly accepted")
			}
		}
		if requests.Load() != 0 {
			t.Fatal("refused trust reached target")
		}
		t.Log("refused 3 attempts; target_requests=0")
	}
}

func panelECHKeys(t *testing.T, bin string) (string, string) {
	t.Helper()
	out, err := exec.Command(bin, "tls", "ech", "--serverName", "public-name.test").Output()
	if err != nil {
		t.Fatal("official ECH generator failed")
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "ECH config list:") || !strings.HasPrefix(lines[2], "ECH server keys:") {
		t.Fatal("unexpected official ECH generator format")
	}
	return strings.TrimSpace(lines[1]), strings.TrimSpace(lines[3])
}

func panelMLDSAKeys(t *testing.T, bin string) (string, string) {
	t.Helper()
	out, err := exec.Command(bin, "mldsa65").Output()
	if err != nil {
		t.Fatal("official ML-DSA-65 generator failed")
	}
	var seed, verify string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "Seed: ") {
			seed = strings.TrimPrefix(line, "Seed: ")
		}
		if strings.HasPrefix(line, "Verify: ") {
			verify = strings.TrimPrefix(line, "Verify: ")
		}
	}
	if seed == "" || verify == "" {
		t.Fatal("unexpected official ML-DSA-65 generator format")
	}
	return seed, verify
}

func panelTrafficCertificate(t *testing.T, realityTarget bool) (string, string, tls.Certificate, []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Own panel TLS fixture"},
		// Both inner and public names are trusted: a plaintext ECH fallback
		// could otherwise fail merely because its certificate name was wrong.
		DNSNames:  []string{"localhost", "public-name.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if realityTarget {
		// The documented ML-DSA-65 REALITY target needs >=3500B of
		// certificate chain. This noncritical own-test extension supplies
		// ordinary certificate bytes, signed through the standard X509 API.
		padding, err := asn1.Marshal(bytes.Repeat([]byte("own local TLS fixture "), 200))
		if err != nil {
			t.Fatal(err)
		}
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, Value: padding}}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalECPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pair.Leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	if os.WriteFile(certPath, certPEM, 0600) != nil || os.WriteFile(keyPath, keyPEM, 0600) != nil {
		t.Fatal("write own fixture certificate failed")
	}
	return certPath, keyPath, pair, der
}
