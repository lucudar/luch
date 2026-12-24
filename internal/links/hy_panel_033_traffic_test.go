package links_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/xrayconf"
)

// Functional standard TLS/ECH interoperability only. All trust material,
// passwords, mask settings and listeners are generated for this localhost run.
func TestLocalHYPanel033Traffic(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required: official SHA-pinned Xray26.12.22")
	}
	ca, cert, key, leafPin, spkiPin := panel033Certificates(t)
	ech, echKeys := panel033GenerateECH(t, bin)
	foreignECH, _ := panel033GenerateECH(t, bin)
	payload := bytes.Repeat([]byte("panel033"), 69632) // 557056 bytes each direction
	var requests atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(payload)+1)))
		if err != nil || !bytes.Equal(body, payload) {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer target.Close()
	foreignPin := strings.Repeat("09", 32)
	for _, scenario := range []string{
		"pin", "pin-list", "pin-list-foreign", "SPKI-is-not-leaf",
		"vcn", "vcn-foreign", "vcn-alternatives",
		"ech", "ech-foreign", "ech-vcn", "ech-vcn-foreign", "ech-pin-list-foreign",
		"gecko", "gecko-foreign", "ech-gecko-pin-list",
	} {
		t.Run(scenario, func(t *testing.T) {
			port := tailPort(t, "udp")
			serverTLS := map[string]any{
				"alpn":         []string{"h3"},
				"certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}},
			}
			serverStream := map[string]any{
				"network": "hysteria", "security": "tls", "tlsSettings": serverTLS,
				"hysteriaSettings": map[string]any{"version": 2},
			}
			q := url.Values{"sni": {"localhost"}}
			isPin := scenario == "pin" || strings.Contains(scenario, "pin-list") || scenario == "SPKI-is-not-leaf"
			isECH := strings.Contains(scenario, "ech")
			isGecko := strings.Contains(scenario, "gecko")
			negative := strings.Contains(scenario, "foreign") || scenario == "SPKI-is-not-leaf"
			if isPin {
				q.Set("pinSHA256", leafPin)
				if strings.Contains(scenario, "pin-list") {
					q.Set("pinSHA256", foreignPin+","+leafPin)
				}
				if strings.Contains(scenario, "pin-list-foreign") {
					q.Set("pinSHA256", foreignPin+","+strings.Repeat("0a", 32))
				}
				if scenario == "SPKI-is-not-leaf" {
					q.Set("pinSHA256", spkiPin)
				}
			}
			if strings.Contains(scenario, "vcn") {
				// Independent from SNI, not an alias for SNI.
				q.Set("sni", "front.invalid")
				q.Set("vcn", "localhost")
				if strings.Contains(scenario, "vcn-foreign") {
					q.Set("sni", "localhost")
					q.Set("vcn", "foreign.invalid")
				} else if scenario == "vcn-alternatives" {
					q.Set("vcn", "foreign.invalid,localhost")
				}
			}
			if isECH {
				serverTLS["echServerKeys"] = echKeys
				q.Set("ech", ech)
				if scenario == "ech-foreign" {
					q.Set("ech", foreignECH)
				}
			}
			if isGecko {
				q.Set("obfs", "gecko")
				q.Set("obfs-password", "own-gecko-password")
				q.Set("minPacketSize", "512")
				q.Set("maxPacketSize", "1200")
				serverStream["finalmask"] = map[string]any{"udp": []any{map[string]any{
					"type": "salamander", "settings": map[string]any{
						"password": "own-gecko-password", "packetSize": "512-1200",
					},
				}}}
				if scenario == "gecko-foreign" {
					q.Set("obfs-password", "foreign-gecko-password")
				}
			}
			server := map[string]any{
				"log": map[string]any{"loglevel": "debug"},
				"inbounds": []any{map[string]any{
					"listen": "127.0.0.1", "port": port, "protocol": "hysteria",
					"settings":       map[string]any{"version": 2, "users": []any{map[string]any{"auth": "own-panel-password"}}},
					"streamSettings": serverStream,
				}},
				"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
					"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
				}}},
			}
			stopServer, _ := panel033StartCore(t, bin, server, scenario+"-server")
			s := one(t, "hy2://own-panel-password@127.0.0.1:"+strconv.Itoa(port)+"?"+q.Encode())
			if s.Unsupported != "" || s.Core != "xray" {
				t.Fatalf("required supported panel fields: %s", s.Unsupported)
			}
			out := object(t, s.Outbound)
			if !isPin {
				// Ordinary CA trust, never allowInsecure. Leaf-pin scenarios
				// intentionally receive NO fixture CA.
				out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["certificates"] = []any{
					map[string]any{"usage": "verify", "certificateFile": ca},
				}
				s.Outbound, _ = json.Marshal(out)
			}
			httpPort := tailPort(t, "tcp")
			config, err := xrayconf.Build(xrayconf.Input{
				Server: s, Settings: model.Settings{Mode: "proxy"}, HTTPPort: httpPort,
				User: "local", Pass: "own-proxy-password",
				Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Own panel fixture","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)},
			})
			if err != nil {
				t.Fatal(err)
			}
			clientConfig := object(t, config)
			clientConfig["log"] = map[string]any{"loglevel": "debug"}
			_, logPath := panel033StartCore(t, bin, clientConfig, scenario+"-client")
			address := "127.0.0.1:" + strconv.Itoa(httpPort)
			tailWaitListener(t, address)
			proxy, _ := url.Parse("http://local:own-proxy-password@" + address)
			tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
			before := requests.Load()
			request := func() bool {
				response, err := client.Post(target.URL, "application/octet-stream", bytes.NewReader(payload))
				if err != nil {
					return false
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				return err == nil && response.StatusCode == 200 && bytes.Equal(body, payload)
			}
			if negative {
				for range 3 {
					if request() {
						t.Fatal("foreign trust/mask unexpectedly carried traffic")
					}
				}
				if got := requests.Load() - before; got != 0 {
					t.Fatalf("foreign trust/mask reached %d target requests", got)
				}
				t.Log("refused 3 attempts, target requests=0")
				return
			}
			if !request() {
				t.Fatal("expected exact localhost upload and download")
			}
			if requests.Load()-before != 1 {
				t.Fatal("missing target request")
			}
			if isECH {
				log, _ := os.ReadFile(logPath)
				if !bytes.Contains(log, []byte("ECHAccepted true")) {
					t.Fatalf("traffic alone does not prove ECH acceptance:\n%s", log)
				}
				t.Log("core reports ECHAccepted true")
			}
			t.Logf("uploaded=%d downloaded=%d target requests=1", len(payload), len(payload))
			stopServer()
			before = requests.Load()
			if request() || requests.Load() != before {
				t.Fatal("stopped-server control unexpectedly reached target")
			}
			t.Log("stopped-server control refused, target requests=0")
		})
	}
}

// Source-level schema differences are also checked against the exact official
// secondary binary. These are config checks, NOT sing-box traffic proof.
func TestHYPanel033SingboxBoundaries(t *testing.T) {
	bin := os.Getenv("SINGBOX_BIN")
	if bin == "" {
		t.Skip("SINGBOX_BIN required: official SHA-pinned sing-box1.14.11")
	}
	for _, feature := range []string{"gecko", "pinnedPeerCertSha256", "verifyPeerCertByName"} {
		t.Run(feature, func(t *testing.T) {
			tls := map[string]any{"enabled": true, "server_name": "localhost"}
			out := map[string]any{
				"type": "hysteria2", "server": "127.0.0.1", "server_port": 443,
				"password": "own-panel-password", "tls": tls,
			}
			expected := feature
			if feature == "gecko" {
				out["obfs"] = map[string]any{
					"type": "gecko", "password": "own-mask",
					"min_packet_size": 512, "max_packet_size": 1200,
				}
			} else if feature == "pinnedPeerCertSha256" {
				tls[feature] = strings.Repeat("01", 32)
			} else {
				tls[feature] = "localhost"
			}
			data, err := json.Marshal(map[string]any{"outbounds": []any{out}})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), feature+".json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			output, err := exec.Command(bin, "check", "-c", path).CombinedOutput()
			if feature == "gecko" {
				if err != nil {
					t.Fatalf("official secondary core supports Gecko: %v\n%s", err, output)
				}
				t.Log("official secondary-core Gecko config accepted; config-check only, no sing-box Gecko traffic claim")
				return
			}
			if err == nil || !strings.Contains(string(output), expected) {
				t.Fatalf("expected exact core schema refusal %q: %v\n%s", expected, err, output)
			}
			t.Logf("official secondary-core config refusal: %s", strings.TrimSpace(string(output)))
		})
	}
}

func panel033GenerateECH(t *testing.T, bin string) (string, string) {
	t.Helper()
	out, err := exec.Command(bin, "tls", "ech", "--serverName", "public.example.test").CombinedOutput()
	if err != nil {
		t.Fatalf("official ECH generator: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], "ECH config list:") || !strings.Contains(lines[2], "ECH server keys:") {
		t.Fatal("unexpected official ECH output")
	}
	return strings.TrimSpace(lines[1]), strings.TrimSpace(lines[3])
}

func panel033StartCore(t *testing.T, bin string, config map[string]any, name string) (func(), string) {
	t.Helper()
	dir := t.TempDir()
	path, logPath := filepath.Join(dir, name+".json"), filepath.Join(dir, name+".log")
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "run", "-test", "-config", path).CombinedOutput(); err != nil {
		t.Fatalf("official Xray config check: %v\n%s", err, out)
	}
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-config", path)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = log.Close()
		})
	}
	t.Cleanup(func() {
		stop()
		content, _ := os.ReadFile(logPath)
		if t.Failed() {
			t.Logf("own core %s output:\n%s", name, content)
		}
		if root := os.Getenv("HY_PANEL_033_ARTIFACT_DIR"); root != "" {
			if err := os.MkdirAll(root, 0700); err != nil {
				t.Error(err)
			} else if err := os.WriteFile(filepath.Join(root, name+".log"), content, 0600); err != nil {
				t.Error(err)
			}
		}
	})
	return stop, logPath
}

func panel033Certificates(t *testing.T) (string, string, string, string, string) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey, leafKey := newKey(), newKey()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Own panel CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	leafHash, spkiHash := sha256.Sum256(leafDER), sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	private, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	return write("ca.pem", caPEM), write("chain.pem", append(certPEM, caPEM...)),
		write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})),
		hex.EncodeToString(leafHash[:]), hex.EncodeToString(spkiHash[:])
}
