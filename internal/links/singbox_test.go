package links_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/links"
)

func singFixtures() map[string]string {
	return map[string]string{
		"HY1 URI":           "hysteria://example.test:443?auth=p%40ss&peer=edge.test&upmbps=20&downmbps=50&obfs=xplus&obfsParam=obfs-password",
		"HY1 defaults":      "hysteria://example.test:443?auth=password",
		"HY1 ranges":        "hysteria://example.test:443?auth=password&mport=443,5000-5100&hopInterval=15&up=30&down=60",
		"HY2 obfs":          "hy2://user:p%40ss@example.test:443?sni=edge.test&obfs=gecko&obfs-password=obfs-password&up=20",
		"HY2 ranges":        "hysteria2://p%40ss@example.test:443?mport=443,5000-5100&hopInterval=15s&alpn=h3&up=20&down=50&obfs=gecko&obfs-password=obfs-password",
		"TUIC URI":          "tuic://" + uuid + ":p%40ss@example.test:443?sni=edge.test&congestion_control=bbr&udp_relay_mode=quic&heartbeat=10s",
		"AnyTLS URI":        "anytls://p%40ss%3Aword@example.test:443?sni=edge.test&idle-session-check-interval=30s&idle-session-timeout=45s&min-idle-session=2&fp=chrome",
		"HY1 Clash":         "proxies:\n- {name: HY1, type: hysteria, server: example.test, port: 443, auth-str: password, obfs: obfs-password, up: 20, down: 50, sni: edge.test}",
		"HY2 Clash":         "proxies:\n- {name: HY2, type: hysteria2, server: example.test, port: 443, password: password, obfs: gecko, obfs-password: obfs-password, ports: '443,5000-5100', hop-interval: 15, up: 20, down: 50, alpn: [h3]}",
		"TUIC Clash":        "proxies:\n- {name: TUIC, type: tuic, server: example.test, port: 443, uuid: '" + uuid + "', password: password, congestion-controller: bbr, udp-relay-mode: native, heartbeat-interval: 10000, alpn: [h3], udp: true}",
		"AnyTLS Clash":      "proxies:\n- {name: AnyTLS, type: anytls, server: example.test, port: 443, password: password, idle-session-timeout: 45, min-idle-session: 2, client-fingerprint: chrome, sni: edge.test}",
		"HY1 JSON":          `{"type":"hysteria","server":"example.test","server_port":443,"auth_str":"password","obfs":"obfs-password","up_mbps":20,"down_mbps":50,"tls":{"enabled":true,"server_name":"edge.test"}}`,
		"HY1 JSON defaults": `{"type":"hysteria","server":"example.test","server_port":443,"auth_str":"password","tls":{"enabled":true}}`,
		"HY2 JSON":          `{"type":"hysteria2","server":"example.test","server_ports":["443","5000:5100"],"hop_interval":"15s","password":"password","obfs":{"type":"salamander","password":"obfs-password"},"tls":{"enabled":true,"server_name":"edge.test"}}`,
		"TUIC JSON":         `{"type":"tuic","server":"example.test","server_port":443,"uuid":"` + uuid + `","password":"password","tls":{"enabled":true,"alpn":["h3"]}}`,
		"AnyTLS JSON":       `{"type":"anytls","server":"example.test","server_port":443,"password":"password","idle_session_timeout":"45s","min_idle_session":2,"tls":{"enabled":true,"server_name":"edge.test"}}`,
		"SS legacy JSON":    `{"type":"shadowsocks","server":"example.test","server_port":8388,"method":"aes-128-cfb","password":"password"}`,
		"Naive JSON":        `{"type":"naive","server":"example.test","server_port":443,"username":"user","password":"password","tls":{"enabled":true,"server_name":"edge.test"}}`,
	}
}

func TestSingFormatsAndEnvelope(t *testing.T) {
	for name, fixture := range singFixtures() {
		for _, wrapped := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "", true: " base64"}[wrapped], func(t *testing.T) {
				text := fixture
				if wrapped {
					text = b64(text)
				}
				s := one(t, text)
				if !parsedUsable(s) {
					t.Fatalf("unexpected unsupported: %s", s.Unsupported)
				}
				if s.Core != "singbox" || len(s.Outbound) != 0 || len(s.FullConfig) != 0 || !json.Valid(s.SingBox) || s.Address != "example.test" || s.Port < 1 {
					t.Fatal("wrong core, endpoint or isolation")
				}
				if s.ID != one(t, text).ID {
					t.Fatal("unstable ID")
				}
			})
		}
	}
}

func TestSingExactFields(t *testing.T) {
	s := one(t, singFixtures()["HY2 obfs"])
	o := object(t, s.SingBox)
	if o["password"] != "user:p@ss" || o["obfs"].(map[string]any)["password"] != "obfs-password" {
		t.Fatal("auth or obfs corrupted")
	}
	s = one(t, singFixtures()["HY2 ranges"])
	o = object(t, s.SingBox)
	if o["server_port"] != nil || len(o["server_ports"].([]any)) != 2 || o["hop_interval"] != "15s" || o["up_mbps"] != float64(20) || o["down_mbps"] != float64(50) {
		t.Fatal("hopping or provider bandwidth lost")
	}
	s = one(t, singFixtures()["HY1 defaults"])
	o = object(t, s.SingBox)
	if o["up_mbps"] != float64(20) || o["down_mbps"] != float64(50) || len(s.Notes) == 0 {
		t.Fatal("HY1 fallback not explicit")
	}
	s = one(t, "hysteria://example.test:443?auth=password&up=99")
	o = object(t, s.SingBox)
	if o["up_mbps"] != float64(99) || o["down_mbps"] != float64(50) {
		t.Fatal("fallback overrode provider")
	}
	s = one(t, "hy2://password@example.test:443?obfs=gecko&obfs-password=obfs-password")
	o = object(t, s.SingBox)
	if o["up_mbps"] != nil || o["down_mbps"] != nil {
		t.Fatal("HY2 BBR default lost")
	}
	s = one(t, singFixtures()["AnyTLS URI"])
	o = object(t, s.SingBox)
	if o["password"] != "p@ss:word" || o["min_idle_session"] != float64(2) || o["idle_session_timeout"] != "45s" {
		t.Fatal("AnyTLS auth/settings lost")
	}
}

func TestInsecureIsExplicitAndVisible(t *testing.T) {
	for _, prefix := range []string{"hysteria://example.test:443?auth=password", "hy2://password@example.test:443", "tuic://" + uuid + ":password@example.test:443", "anytls://password@example.test:443"} {
		sep := "?"
		if strings.Contains(prefix, "?") {
			sep = "&"
		}
		for _, flag := range []string{"", "false", "true", "1", "0"} {
			text := prefix
			if flag != "" {
				text += sep + "insecure=" + flag
			}
			s := one(t, text)
			if !parsedUsable(s) {
				t.Fatal("valid TLS flag rejected")
			}
			explicit := flag == "true" || flag == "1"
			if (s.Security == "tls-insecure") != explicit {
				t.Fatal("TLS warning metadata mismatch")
			}
			out := s.SingBox
			if len(out) == 0 {
				o := object(t, s.Outbound)
				tls := o["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
				if (tls["allowInsecure"] == true) != explicit {
					t.Fatal("Xray insecure not explicit")
				}
			} else {
				tls := object(t, out)["tls"].(map[string]any)
				if (tls["insecure"] == true) != explicit {
					t.Fatal("sing-box insecure not explicit")
				}
			}
			if explicit && len(s.Notes) == 0 {
				t.Fatal("missing insecure note")
			}
		}
	}
	for _, text := range []string{
		"proxies:\n- {type: anytls, server: example.test, port: 443, password: password, skip-cert-verify: true}",
		`{"type":"anytls","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true,"insecure":true}}`,
		"trojan://password@example.test:443?allowInsecure=1",
		`{"protocol":"trojan","settings":{"address":"example.test","port":443,"password":"password"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}`,
	} {
		s := one(t, text)
		if s.Security != "tls-insecure" || len(s.Notes) == 0 {
			t.Fatal("explicit insecure hidden in imported format")
		}
	}
}

func TestSingFullConfigExtractsOnlyIndependentOutbounds(t *testing.T) {
	text := `{"inbounds":[{"type":"mixed","listen":"0.0.0.0","listen_port":9999}],"route":{"final":"private-route"},"dns":{"servers":[]},"experimental":{"cache_file":{"enabled":true,"path":"private-file"}},"outbounds":[{"type":"direct","tag":"direct"},{"type":"anytls","tag":"a","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true}},{"type":"selector","tag":"s","outbounds":["a"]},{"type":"tuic","tag":"t","server":"example.test","server_port":443,"uuid":"` + uuid + `","password":"password","tls":{"enabled":true},"detour":"a"},{"type":"hysteria2","tag":"h","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true}}]}`
	items, err := links.Parse(text)
	if err != nil || len(items) != 4 {
		t.Fatalf("count %d error %v", len(items), err)
	}
	for i, s := range items {
		if len(s.FullConfig) != 0 || len(s.Outbound) != 0 || strings.Contains(string(s.SingBox), "private-route") || strings.Contains(string(s.SingBox), "private-file") || strings.Contains(string(s.SingBox), "inbounds") {
			t.Fatal("unsafe top-level config imported")
		}
		if (i == 0 || i == 3) != (s.Unsupported == "") {
			t.Fatal("dependency support mismatch")
		}
	}
	items, err = links.Parse("[" + text + "," + text + "]")
	if err != nil || len(items) != 8 {
		t.Fatal("sing-box array flattening failed")
	}
}

func TestSingUnsafeAndMalformedRemainRedacted(t *testing.T) {
	secret := "private-password-uuid-token"
	for _, text := range []string{
		"tuic://" + secret + "@example.test:443",
		"tuic://" + uuid + ":" + secret + "@example.test:443?congestion_control=invalid",
		"anytls://" + secret + "@example.test:443?insecure=garbage",
		"hy2://" + secret + "@example.test:443?mport=70000-80000",
		"hy2://" + secret + "@example.test:443?mport=5000-4000",
		"hy2://" + secret + "@example.test:443?obfs=salamander",
		"hy2://" + secret + "@example.test:443?pinSHA256=" + secret,
		"hysteria://example.test:443?auth=" + secret + "&protocol=faketcp",
		"hysteria://example.test:443?auth=" + secret + "&obfs=xplus",
		"shadowtls://" + secret + "@example.test:443",
		"ssh://user:" + secret + "@example.test:22",
		`{"type":"wireguard","server":"example.test","server_port":443,"private_key":"` + secret + `"}`,
		`{"type":"anytls","server":"example.test","server_port":443,"password":"` + secret + `"}`,
		"incy://crypt3/" + secret,
	} {
		s := one(t, text)
		if s.Unsupported == "" || strings.Contains(s.Unsupported, secret) || strings.Contains(s.Unsupported, "example.test") {
			t.Fatal("unsupported accepted or leaks")
		}
	}
	for _, field := range []string{
		`"detour":"` + secret + `"`, `"domain_resolver":"` + secret + `"`, `"bind_interface":"` + secret + `"`,
		`"routing_mark":1`, `"protect_path":"` + secret + `"`, `"netns":"` + secret + `"`,
		`"tls":{"enabled":true,"certificate_path":"` + secret + `"}`,
		`"tls":{"enabled":true,"client_certificate":["` + secret + `"]}`,
		`"tls":{"enabled":true,"client_key":["` + secret + `"]}`,
		`"transport":{"path":"/ws","nested":{"config_path":"` + secret + `"}}`,
	} {
		base := `{"type":"anytls","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true},` + field + `}`
		s := one(t, base)
		if s.Unsupported == "" || strings.Contains(s.Unsupported, secret) {
			t.Fatal("filesystem or system field accepted/leaked")
		}
	}
	for _, text := range []string{`{"outbounds":[` + secret, "proxies: [" + secret} {
		_, err := links.Parse(text)
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("unsafe envelope error")
		}
	}
}

func TestCertificatePinSemantics(t *testing.T) {
	hexPin := strings.Repeat("01", 32)
	s := one(t, "hy2://password@example.test:443?pinSHA256="+hexPin)
	if s.Core != "xray" || s.Unsupported != "" {
		t.Fatal("full certificate pin must use Xray")
	}
	tls := object(t, s.Outbound)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if tls["pinnedPeerCertSha256"] == nil || tls["pinnedPeerCertificateChainSha256"] != nil {
		t.Fatal("wrong Xray pin")
	}
	for _, kind := range []string{"anytls://password", "hysteria://password", "tuic://" + uuid + ":password"} {
		s := one(t, kind+"@example.test:443?pinSHA256="+hexPin)
		if s.Unsupported == "" || strings.Contains(string(s.SingBox), "certificate_public_key_sha256") {
			t.Fatal("full pin silently remapped to SPKI")
		}
	}
	// Inline SPKI pins already expressed in native sing-box JSON remain SPKI pins.
	spki := base64.StdEncoding.EncodeToString(make([]byte, 32))
	s = one(t, `{"type":"anytls","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true,"certificate_public_key_sha256":["`+spki+`"]}}`)
	if s.Unsupported != "" || !strings.Contains(string(s.SingBox), spki) {
		t.Fatal("native SPKI pin lost")
	}
	// base64 URL encoding keeps + / and = literal pin data.
	s = one(t, "hy2://password@example.test:443?pinSHA256="+url.QueryEscape(spki))
	if !parsedUsable(s) {
		t.Fatal("base64 pin rejected")
	}
}

// Config checks never dial a server. Real bridge traffic is tested by singconf.
func TestSingBoxConfigurationValidation(t *testing.T) {
	binary := os.Getenv("SINGBOX_BIN")
	if binary == "" {
		t.Skip("SINGBOX_BIN not provided")
	}
	for name, text := range singFixtures() {
		t.Run(name, func(t *testing.T) {
			s := one(t, text)
			b, _ := json.Marshal(map[string]any{"outbounds": []json.RawMessage{s.SingBox}})
			path := filepath.Join(t.TempDir(), "sing.json")
			if os.WriteFile(path, b, 0600) != nil {
				t.Fatal("cannot write synthetic config")
			}
			if output, err := exec.Command(binary, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("sing-box rejected synthetic fixture %s: %s", name, output)
			}
		})
	}
}
