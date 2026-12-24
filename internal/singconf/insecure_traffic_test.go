package singconf

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"luch/internal/links"
	"luch/internal/model"
	"luch/internal/xrayconf"
)

// Regression: Xray 26.12.22 removed allowInsecure, so importing that flag into
// an otherwise valid Xray outbound did not produce a working server. Explicit
// insecure is now a visible trust choice carried by the sing-box adapter.
func TestExplicitInsecureRemoteTLS(t *testing.T) {
	sb, xr := os.Getenv("SINGBOX_BIN"), os.Getenv("XRAY_BIN")
	if sb == "" || xr == "" {
		t.Skip("set SINGBOX_BIN and XRAY_BIN for real TLS fallback regression")
	}
	payload := bytes.Repeat([]byte("explicit-insecure-regression\n"), 8192)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(payload) }))
	defer target.Close()
	cert, key, _ := bridgeCertificate(t)
	const uuid = "11111111-1111-4111-8111-111111111111"
	const password = "own-insecure-fixture-password"
	for _, protocol := range []string{"vless", "vmess", "trojan"} {
		t.Run(protocol, func(t *testing.T) {
			port := bridgeFreePort(t)
			inbound := map[string]any{
				"type": protocol, "listen": "127.0.0.1", "listen_port": port,
				"tls": map[string]any{"enabled": true, "certificate_path": cert, "key_path": key},
			}
			inbound["users"] = []any{map[string]any{"uuid": uuid}}
			if protocol == "trojan" {
				inbound["users"] = []any{map[string]any{"password": password}}
			}
			serverConfig := bridgeJSON(t, map[string]any{
				"log": map[string]any{"level": "warn"}, "inbounds": []any{inbound},
				"outbounds": []any{map[string]any{"type": "direct"}},
			})
			stopVPN := bridgeStartCore(t, sb, false, serverConfig, "insecure-own-server")
			bridgeWaitTCP(t, port)
			endpoint := "127.0.0.1:" + strconv.Itoa(port)
			link := protocol + "://" + uuid + "@" + endpoint + "?security=tls&sni=localhost&allowInsecure=1"
			if protocol == "trojan" {
				link = "trojan://" + password + "@" + endpoint + "?security=tls&sni=localhost&insecure=1"
			}
			if protocol == "vmess" {
				data := bridgeJSON(t, map[string]any{"v": "2", "add": "127.0.0.1", "port": strconv.Itoa(port), "id": uuid, "aid": "0", "scy": "auto", "net": "tcp", "tls": "tls", "sni": "localhost", "allowInsecure": true})
				link = "vmess://" + base64.StdEncoding.EncodeToString(data)
			}
			cases := []struct{ name, text string }{{"share", link}}
			if protocol == "vless" {
				cases = append(cases,
					struct{ name, text string }{"clash", "proxies:\n  - {name: local, type: vless, server: 127.0.0.1, port: " + strconv.Itoa(port) + ", uuid: " + uuid + ", tls: true, servername: localhost, skip-cert-verify: true}\n"},
					struct{ name, text string }{"full-xray-json", string(bridgeJSON(t, map[string]any{
						"inbounds":  []any{map[string]any{"listen": "0.0.0.0", "port": 6666}},
						"outbounds": []any{map[string]any{"protocol": "vless", "settings": map[string]any{"address": "127.0.0.1", "port": port, "id": uuid, "encryption": "none"}, "streamSettings": map[string]any{"network": "raw", "security": "tls", "tlsSettings": map[string]any{"serverName": "localhost", "allowInsecure": true}}}},
					}))},
				)
			}
			var mainPorts []int
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					parsed, err := links.Parse(tc.text)
					if err != nil || len(parsed) != 1 {
						t.Fatalf("parse: %v", err)
					}
					s := parsed[0]
					if s.Unsupported != "" || s.Core != model.CoreSingbox {
						t.Fatalf("missing faithful fallback: core=%s reason=%s", s.Core, s.Unsupported)
					}
					if !strings.Contains(strings.Join(s.Notes, " "), "сервер могут подменить") {
						t.Fatal("explicit insecurity has no visible warning")
					}
					adapter := bridgeFreePort(t)
					settings := model.Settings{Mode: "proxy", Fingerprint: "chrome", Fragment: "on"}
					config, err := Build(Input{Server: s, SocksPort: adapter, User: "local", Pass: "fixture-pass", Settings: settings})
					if err != nil {
						t.Fatal(err)
					}
					var c map[string]any
					if json.Unmarshal(config, &c) != nil {
						t.Fatal("bad adapter config")
					}
					tls := c["outbounds"].([]any)[0].(map[string]any)["tls"].(map[string]any)
					if tls["insecure"] != true || tls["fragment"] != true || tls["utls"].(map[string]any)["fingerprint"] != "chrome" {
						t.Fatal("settings did not reach actual remote TLS")
					}
					bridgeStartCore(t, sb, false, config, "insecure-adapter")
					bridgeWaitTCP(t, adapter)
					s, err = Bridge(s, adapter, "local", "fixture-pass")
					if err != nil {
						t.Fatal(err)
					}
					local := bridgeFreePort(t)
					mainConfig, err := xrayconf.Build(xrayconf.Input{Server: s, SocksPort: local, User: "local", Pass: "fixture-pass", Settings: settings,
						Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Own fixture must cross VPN","GlobalProxy":true,"ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)}})
					if err != nil {
						t.Fatal(err)
					}
					bridgeStartCore(t, xr, true, mainConfig, "insecure-main")
					bridgeWaitTCP(t, local)
					var last error
					for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
						last = bridgeTCPFetch(local, "local", "fixture-pass", target.URL, payload)
						if last == nil {
							break
						}
						time.Sleep(30 * time.Millisecond)
					}
					if last != nil {
						t.Fatalf("explicit insecure remote TLS: %v", last)
					}
					mainPorts = append(mainPorts, local)
					t.Logf("parsed %s %s: %d verified bytes; remote TLS fingerprint and fragment active, insecure warning visible", protocol, tc.name, len(payload))
				})
			}
			if protocol == "vless" {
				// No pin/insecure: our private CA is not trusted by the OS.
				parsed, err := links.Parse("vless://" + uuid + "@" + endpoint + "?security=tls&sni=localhost")
				if err != nil || len(parsed) != 1 || parsed[0].Unsupported != "" {
					t.Fatal("strict link parse failed")
				}
				local := bridgeFreePort(t)
				config, err := xrayconf.Build(xrayconf.Input{Server: parsed[0], SocksPort: local, User: "local", Pass: "fixture-pass", Settings: model.Settings{Mode: "proxy"},
					Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Strict TLS negative","GlobalProxy":true,"ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)}})
				if err != nil {
					t.Fatal(err)
				}
				bridgeStartCore(t, xr, true, config, "strict-no-insecure")
				bridgeWaitTCP(t, local)
				if bridgeTCPFetch(local, "local", "fixture-pass", target.URL, payload) == nil {
					t.Fatal("private/self-signed trust accepted without pin or explicit insecure")
				}
			}
			stopVPN()
			for _, local := range mainPorts {
				if bridgeTCPFetch(local, "local", "fixture-pass", target.URL, payload) == nil {
					t.Fatal("insecure regression traffic bypassed stopped VPN")
				}
			}
		})
	}
}
