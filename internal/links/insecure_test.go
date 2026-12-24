package links_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func insecureFixtures() map[string]string {
	return map[string]string{
		"HY2 basic":          "hy2://password@example.test:443?insecure=1",
		"HY2 masks":          "hy2://password@example.test:443?obfs=salamander&obfs-password=obfs-password&mport=443,5000-5100&hopInterval=15s&insecure=1",
		"VLESS tcp":          "vless://" + uuid + "@example.test:443?security=tls&allowInsecure=1",
		"VLESS ws":           "vless://" + uuid + "@example.test:443?security=tls&insecure=1&type=ws&host=cdn.test&path=%2Fsocket",
		"VLESS grpc":         "vless://" + uuid + "@example.test:443?security=tls&insecure=1&type=grpc&serviceName=service",
		"Trojan httpupgrade": "trojan://password@example.test:443?insecure=1&type=httpupgrade&path=%2Fup&host=cdn.test",
		"VMess ws":           "vmess://" + b64(`{"add":"example.test","port":443,"id":"`+uuid+`","tls":"tls","net":"ws","path":"/socket","allowInsecure":true}`),
		"VLESS full JSON":    `{"inbounds":[{"protocol":"http","listen":"0.0.0.0","port":9999}],"routing":{"rules":[{"outboundTag":"direct"}]},"dns":{"servers":["localhost"]},"outbounds":[{"protocol":"vless","settings":{"address":"example.test","port":443,"id":"` + uuid + `","encryption":"none"},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true}}},{"protocol":"freedom","tag":"direct"}]}`,
		"HTTP JSON":          `{"protocol":"http","settings":{"address":"example.test","port":443,"user":"user","pass":"password"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true,"serverName":"edge.test"}}}`,
		"Trojan Clash":       "proxies:\n- {type: trojan,server: example.test,port: 443,password: password,skip-cert-verify: true}",
	}
}

func TestInsecureFallbackExactSubset(t *testing.T) {
	for name, text := range insecureFixtures() {
		t.Run(name, func(t *testing.T) {
			s := one(t, text)
			if s.Unsupported != "" || s.Core != "singbox" || s.Security != "tls-insecure" || len(s.Outbound) > 0 || len(s.FullConfig) > 0 {
				t.Fatalf("insecure fallback mismatch: %s", s.Unsupported)
			}
			if !strings.Contains(strings.Join(s.Notes, " "), "сервер могут подменить") {
				t.Fatal("missing honest warning")
			}
			if binary := os.Getenv("SINGBOX_BIN"); binary != "" {
				b, _ := json.Marshal(map[string]any{"outbounds": []json.RawMessage{s.SingBox}})
				path := filepath.Join(t.TempDir(), "sing.json")
				if os.WriteFile(path, b, 0600) != nil {
					t.Fatal("write config")
				}
				if output, err := exec.Command(binary, "check", "-c", path).CombinedOutput(); err != nil {
					t.Fatalf("singbox rejected insecure fixture %s: %s", name, output)
				}
			}
		})
	}
	for _, tail := range []string{
		"security=tls&insecure=1&type=xhttp",
		"security=tls&insecure=1&type=hysteria",
		"security=tls&insecure=1&encryption=custom",
		"security=tls&insecure=1&type=grpc&authority=edge.test",
		"security=tls&insecure=bad",
	} {
		s := one(t, "vless://"+uuid+"@example.test:443?"+tail)
		if s.Unsupported == "" {
			t.Fatal("unfaithful fallback silently accepted")
		}
	}
	for _, text := range []string{
		`{"outbounds":[{"protocol":"trojan","settings":{"address":"example.test","port":443,"password":"password"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}},{"protocol":"trojan","settings":{"address":"other.test","port":443,"password":"other"}}]}`,
		`{"outbounds":[{"protocol":"trojan","settings":{"address":"example.test","port":443,"password":"password"},"proxySettings":{"tag":"other"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}]}`,
	} {
		if one(t, text).Unsupported == "" {
			t.Fatal("ambiguous or dependent full-config fallback accepted")
		}
	}
	// A pin is not cancelled by explicit insecure. Xray has no allowInsecure
	// field any more; pin remains the sole trust anchor, visibly disclosed.
	s := one(t, "hy2://password@example.test:443?insecure=1&pinSHA256="+strings.Repeat("01", 32))
	tls := object(t, s.Outbound)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if s.Core != "xray" || s.Unsupported != "" || tls["allowInsecure"] != nil || tls["pinnedPeerCertSha256"] == nil || len(s.Notes) == 0 {
		t.Fatal("pin cancelled by insecure or trust change undisclosed")
	}
}
