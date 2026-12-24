package xrayconf

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/links"
	"luch/internal/model"
)

// This checks functional certificate-pin enforcement with locally generated
// certificates, not cryptographic strength. A wrong pcs must not reach target.
func TestLocalHysteriaPCSAndNeutralParameters(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	payload := make([]byte, 557056)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	var requests atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write(payload)
	}))
	defer target.Close()
	certPath, keyPath, cert := testCertificate(t, t.TempDir())
	_, _, foreignCert := testCertificate(t, t.TempDir())
	hash, foreignHash := sha256.Sum256(cert.Certificate[0]), sha256.Sum256(foreignCert.Certificate[0])
	pin, foreignPin := hex.EncodeToString(hash[:]), hex.EncodeToString(foreignHash[:])
	vpnPort := freePort(t)
	serverData, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": vpnPort, "protocol": "hysteria",
			"settings": map[string]any{"version": 2, "users": []any{map[string]any{"auth": "own-pcs-fixture-password"}}},
			"streamSettings": map[string]any{
				"network": "hysteria", "security": "tls", "hysteriaSettings": map[string]any{"version": 2},
				"tlsSettings": map[string]any{
					"alpn":         []string{"h3"},
					"certificates": []any{map[string]any{"certificateFile": certPath, "keyFile": keyPath}},
				},
			},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom", "settings": map[string]any{
				"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
			},
		}},
	})
	stopServer := startTestCore(t, bin, serverData, "pcs-server")
	for _, tc := range []struct {
		name, tail, format, selectedPin string
		pass                            bool
	}{
		{"neutral-provider-tail", "security=tls&fp=chrome&type=hysteria2&udp=1&fastopen=1&host=&ech=", "", "", true},
		{"insecure-with-correct-pcs", "insecure=1&pcs=" + pin, "", "", true},
		{"insecure-with-foreign-pcs", "insecure=1&pcs=" + foreignPin, "", "", false},
		{"native-json-correct-pin", "", "xray", pin, true},
		{"native-json-foreign-pin", "", "xray", foreignPin, false},
		{"clash-json-correct-pcs", "", "clash", pin, true},
		{"clash-json-foreign-pcs", "", "clash", foreignPin, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "hy2://own-pcs-fixture-password@127.0.0.1:" + strconv.Itoa(vpnPort) + "?sni=localhost&" + tc.tail
			switch tc.format {
			case "xray":
				raw, _ := json.Marshal(map[string]any{
					"protocol": "hysteria",
					"settings": map[string]any{"version": 2, "address": "127.0.0.1", "port": vpnPort},
					"streamSettings": map[string]any{
						"network": "hysteria", "security": "tls",
						"hysteriaSettings": map[string]any{"version": 2, "auth": "own-pcs-fixture-password"},
						"tlsSettings":      map[string]any{"serverName": "localhost", "allowInsecure": true, "pinnedPeerCertSha256": tc.selectedPin},
					},
				})
				source = string(raw)
			case "clash":
				raw, _ := json.Marshal(map[string]any{"proxies": []any{map[string]any{
					"name": "Own PCS fixture", "type": "hysteria2", "server": "127.0.0.1",
					"port": vpnPort, "password": "own-pcs-fixture-password", "sni": "localhost",
					"skip-cert-verify": true, "pcs": tc.selectedPin,
				}}})
				source = string(raw)
			}
			rows, err := links.Parse(source)
			if err != nil || len(rows) != 1 {
				t.Fatalf("parse: %v", err)
			}
			row := rows[0]
			wantSecurity := "tls-pin"
			if tc.name == "neutral-provider-tail" {
				wantSecurity = "tls"
			}
			if row.Unsupported != "" || row.Core != model.CoreXray || row.Security != wantSecurity || strings.Contains(string(row.Outbound), "allowInsecure") {
				t.Fatalf("pin was ignored or overridden: core=%s security=%s reason=%s", row.Core, row.Security, row.Unsupported)
			}
			if tc.name == "neutral-provider-tail" {
				// This case has no pin or insecure override. Trust only our
				// runtime fixture CA; pinned cases below receive no added CA.
				var out map[string]any
				if err := json.Unmarshal(row.Outbound, &out); err != nil {
					t.Fatal(err)
				}
				object(object(out, "streamSettings"), "tlsSettings")["certificates"] = []any{map[string]any{"usage": "verify", "certificateFile": certPath}}
				row.Outbound, _ = json.Marshal(out)
			}
			httpPort := freePort(t)
			config, err := Build(Input{
				Server: row, Settings: model.Settings{Mode: "proxy"}, HTTPPort: httpPort,
				User: "local", Pass: "own-local-pcs-proxy-password",
				Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Local PCS trust fixture","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)},
			})
			if err != nil {
				t.Fatal(err)
			}
			stopClient := startTestCore(t, bin, config, "pcs-client")
			defer stopClient()
			address := "127.0.0.1:" + strconv.Itoa(httpPort)
			deadline := time.Now().Add(5 * time.Second)
			ready := false
			for time.Now().Before(deadline) {
				conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
				if err == nil {
					conn.Close()
					ready = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !ready {
				t.Fatal("test client did not listen")
			}
			proxy, _ := url.Parse("http://" + address)
			proxy.User = url.UserPassword("local", "own-local-pcs-proxy-password")
			tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
			get := func() bool {
				response, err := client.Get(target.URL)
				if err != nil {
					return false
				}
				defer response.Body.Close()
				body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(payload)+1)))
				return err == nil && response.StatusCode == http.StatusOK && bytes.Equal(body, payload)
			}
			before := requests.Load()
			if !tc.pass {
				for i := 0; i < 3; i++ {
					if get() {
						t.Fatal("foreign pcs was accepted despite insecure=1")
					}
				}
				if requests.Load() != before {
					t.Fatal("wrong certificate pin reached the protected target")
				}
				t.Log("foreign pcs rejected; protected target received zero requests")
				return
			}
			deadline = time.Now().Add(10 * time.Second)
			passed := false
			for time.Now().Before(deadline) {
				if get() {
					passed = true
					break
				}
				time.Sleep(30 * time.Millisecond)
			}
			if !passed {
				t.Fatal("correct leaf pcs did not carry the expected payload")
			}
			t.Logf("verified %d bytes with enforced TLS trust (%s)", len(payload), wantSecurity)
		})
	}
	stopServer()
}
