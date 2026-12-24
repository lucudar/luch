package links_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/xrayconf"
)

func TestLocalNativeTLSConstraints033(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for native JSON certificate-constraint traffic")
	}
	cert, key := tailCertificate(t)
	chain, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := pem.Decode(chain)
	if leaf == nil {
		t.Fatal("own runtime leaf certificate missing")
	}
	digest := sha256.Sum256(leaf.Bytes)
	pin := hex.EncodeToString(digest[:])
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
	vpnPort := tailPort(t, "tcp")
	tailStartCore(t, bin, "xray", map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": vpnPort, "protocol": "trojan",
			"settings": map[string]any{"clients": []any{map[string]any{"password": "own-native-tls-password"}}},
			"streamSettings": map[string]any{
				"network": "tcp", "security": "tls",
				"tlsSettings": map[string]any{"certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}},
			},
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
			"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
		}}},
	}, "native-server")
	tailWaitListener(t, "127.0.0.1:"+strconv.Itoa(vpnPort))
	for _, full := range []bool{false, true} {
		for _, tc := range []struct {
			name, names, pins string
			trustCA, pass     bool
		}{
			{"name-insecure-correct", "localhost", "", true, true},
			{"name-insecure-foreign", "foreign.test", "", true, false},
			{"name-insecure-untrusted", "localhost", "", false, false},
			{"pin-list-insecure-correct", "", pin + "," + strings.Repeat("01", 32), false, true},
			{"pin-list-insecure-foreign", "", strings.Repeat("01", 32) + "," + strings.Repeat("02", 32), false, false},
		} {
			t.Run(map[bool]string{false: "outbound", true: "full"}[full]+"/"+tc.name, func(t *testing.T) {
				tls := map[string]any{"serverName": "decoy.test", "allowInsecure": true}
				if tc.names != "" {
					tls["verifyPeerCertByName"] = tc.names
				}
				if tc.pins != "" {
					tls["pinnedPeerCertSha256"] = tc.pins
				}
				if tc.trustCA {
					tls["certificates"] = []any{map[string]any{"usage": "verify", "certificateFile": cert}}
				}
				out := map[string]any{
					"protocol": "trojan", "settings": map[string]any{
						"address": "127.0.0.1", "port": vpnPort, "password": "own-native-tls-password",
					},
					"streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": tls},
				}
				var source any = out
				if full {
					source = map[string]any{"outbounds": []any{out}}
				}
				raw, _ := json.Marshal(source)
				server := one(t, string(raw))
				if server.Unsupported != "" || server.Core != model.CoreXray || strings.Contains(string(server.Outbound), `"allowInsecure":true`) {
					t.Fatalf("native explicit trust constraint was lost: %s", server.Unsupported)
				}
				httpPort := tailPort(t, "tcp")
				config, err := xrayconf.Build(xrayconf.Input{
					Server: server, Settings: model.Settings{Mode: "proxy"}, HTTPPort: httpPort,
					User: "local", Pass: "own-native-proxy-password",
					Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Own native TLS fixture","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)},
				})
				if err != nil {
					t.Fatal(err)
				}
				tailStartCore(t, bin, "xray", object(t, config), "native-client")
				address := "127.0.0.1:" + strconv.Itoa(httpPort)
				tailWaitListener(t, address)
				proxy, _ := url.Parse("http://" + address)
				proxy.User = url.UserPassword("local", "own-native-proxy-password")
				tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
				defer tr.CloseIdleConnections()
				client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
				get := func() bool {
					response, err := client.Get(target.URL)
					if err != nil {
						return false
					}
					defer response.Body.Close()
					body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(payload)+1)))
					return err == nil && response.StatusCode == 200 && bytes.Equal(body, payload)
				}
				before := requests.Load()
				if !tc.pass {
					for i := 0; i < 3; i++ {
						if get() {
							t.Fatal("native foreign/untrusted certificate constraint was accepted")
						}
					}
					if requests.Load() != before {
						t.Fatal("rejected native trust constraint reached protected target")
					}
					t.Log("three refused requests, zero target requests despite allowInsecure")
					return
				}
				if !get() {
					t.Fatal("correct native constraint did not transfer exact557056 bytes")
				}
				t.Log("verified557056 bytes with native trust constraint; no insecure override")
			})
		}
	}
}
