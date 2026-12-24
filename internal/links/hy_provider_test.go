package links_test

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/links"
)

// Synthetic equivalents of 3x-ui internal/sub/service.go hysteriaLinkParams:
// https://github.com/MHSanaei/3x-ui/blob/10b8dc2800e1d4260ff88a77a94007b17246a24c/internal/sub/service.go#L1747-L1882
// Remnawave finalmask forms:
// https://github.com/remnawave/backend/blob/6853666801d6d1925b6aec55824106100485777a/src/modules/subscription-template/generators/xray.generator.service.ts#L174-L212
// the emitter always adds security=tls, including when SNI is absent.
// No production subscription, endpoint or credential is used.
func TestHysteriaProviderExplicitTLS(t *testing.T) {
	for name, text := range map[string]string{
		"HY2":                      "hysteria2://password@example.test:443?security=tls",
		"HY2 alias":                "hy2://p%40ss@example.test:443/?security=tls&sni=edge.test",
		"HY2 IP SNI":               "hy2://password@192.0.2.1:443?security=tls&sni=edge.test",
		"HY2 masks":                "hy2://password@example.test:443?security=tls&obfs=salamander&obfs-password=mask-password&mport=443,5000-5100",
		"HY2 pin":                  "hy2://password@example.test:443?security=tls&pinSHA256=" + strings.Repeat("01", 32),
		"HY2 pcs":                  "hy2://password@example.test:443?security=tls&pcs=" + strings.Repeat("01", 32),
		"HY2 pcs insecure":         "hy2://password@example.test:443?security=tls&pcs=" + strings.Repeat("01", 32) + "&insecure=1",
		"HY2 insecure":             "hy2://password@example.test:443?security=tls&insecure=1",
		"HY2 fingerprint":          "hy2://password@example.test:443?security=tls&fp=chrome&sni=edge.test",
		"HY2 fingerprint insecure": "hy2://password@example.test:443?security=tls&fp=chrome&insecure=1",
		"HY1":                      "hysteria://password@example.test:443?security=tls",
		"HY1 fingerprint":          "hysteria://password@example.test:443?security=tls&fp=chrome",
		"HY1 alias":                "hy://example.test:443?security=tls&auth=password&peer=edge.test&upmbps=20&downmbps=50",
		"Remnawave mask":           "hysteria2://password@example.test:443/?obfs=salamander&obfs-password=mask-password&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"mask-password"}}]}`),
		"Remnawave hop":            "hysteria2://password@example.test:443/?fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"mask-password"}},{"type":"udphop","settings":{"mode":"intervalRemote","interval":15,"remotePorts":"443,5000-5100"}}]}`),
		"Remnawave bandwidth":      "hysteria2://password@example.test:443/?fm=" + url.QueryEscape(`{"quicParams":{"congestion":"brutal","brutalUp":"20mbps","brutalDown":"50mbps"}}`),
		"Remnawave BBR":            "hysteria2://password@example.test:443/?fm=" + url.QueryEscape(`{"quicParams":{"congestion":"bbr"}}`),
	} {
		t.Run(name, func(t *testing.T) {
			s := one(t, text)
			if s.Unsupported != "" {
				t.Fatalf("provider explicit TLS rejected: %s", s.Unsupported)
			}
			raw, binary, args := s.Outbound, os.Getenv("XRAY_BIN"), []string{"run", "-test", "-config"}
			if s.Core == "singbox" {
				raw, binary, args = s.SingBox, os.Getenv("SINGBOX_BIN"), []string{"check", "-c"}
			}
			if s.Protocol == "hysteria" && !strings.Contains(strings.Join(s.Notes, " "), "пробном режиме") {
				t.Fatal("HY1 trial disclosure lost")
			}
			if !strings.Contains(text, "insecure=1") && s.Protocol == "hysteria2" && s.Core != "xray" {
				t.Fatal("explicit TLS changed default HY2 core")
			}
			if strings.Contains(text, "fp=chrome") {
				if !strings.Contains(string(raw), `"fingerprint":"chrome"`) || !strings.Contains(strings.Join(s.Notes, " "), "не применяется к QUIC") {
					t.Fatal("QUIC fingerprint metadata or limitation lost")
				}
				if s.Core == "singbox" {
					tls := object(t, raw)["tls"].(map[string]any)
					if tls["utls"].(map[string]any)["enabled"] != false {
						t.Fatal("TCP uTLS accidentally enabled for QUIC")
					}
				}
			}
			if name == "Remnawave hop" {
				stream := object(t, raw)["streamSettings"].(map[string]any)
				masks := stream["finalmask"].(map[string]any)["udp"].([]any)
				if len(masks) != 2 || masks[0].(map[string]any)["settings"].(map[string]any)["password"] != "mask-password" {
					t.Fatal("finalmask Salamander lost")
				}
				hop := masks[1].(map[string]any)["settings"].(map[string]any)
				if hop["remotePorts"] != "443,5000-5100" || hop["interval"] != float64(15) {
					t.Fatal("finalmask hopping lost")
				}
			}
			if name == "Remnawave bandwidth" || name == "Remnawave BBR" {
				stream := object(t, raw)["streamSettings"].(map[string]any)
				quic := stream["finalmask"].(map[string]any)["quicParams"].(map[string]any)
				if name == "Remnawave bandwidth" && (quic["congestion"] != "brutal" || quic["brutalUp"] != "20mbps" || quic["brutalDown"] != "50mbps") {
					t.Fatal("provider bandwidth lost")
				}
				if name == "Remnawave BBR" && quic["congestion"] != "bbr" {
					t.Fatal("explicit BBR lost")
				}
			}
			if !strings.Contains(text, "insecure=1") && (strings.Contains(string(raw), `"insecure":true`) || strings.Contains(string(raw), `"allowInsecure":true`)) {
				t.Fatal("explicit TLS disabled certificate verification")
			}
			if binary == "" {
				return
			}
			config, _ := json.Marshal(map[string]any{"outbounds": []json.RawMessage{raw}})
			path := filepath.Join(t.TempDir(), "synthetic.json")
			if err := os.WriteFile(path, config, 0600); err != nil {
				t.Fatal(err)
			}
			if output, err := exec.Command(binary, append(args, path)...).CombinedOutput(); err != nil {
				t.Fatalf("pinned core rejected synthetic provider form: %s", output)
			}
		})
	}
}

// 3x-ui genHy uses the inbound version in both version fields, including HY1:
// https://github.com/MHSanaei/3x-ui/blob/10b8dc2800e1d4260ff88a77a94007b17246a24c/internal/sub/json_service.go#L1164-L1200
func TestHysteriaProviderNativeHY1(t *testing.T) {
	native := `{"protocol":"hysteria","settings":{"version":1,"address":"example.test","port":443},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"edge.test","fingerprint":"chrome"},"hysteriaSettings":{"version":1,"auth":"password"}}}`
	for _, text := range []string{native, `{"inbounds":[],"outbounds":[` + native + `,{"protocol":"freedom"}],"routing":{}}`} {
		s := one(t, text)
		if s.Unsupported != "" || s.Core != "singbox" || s.Protocol != "hysteria" || len(s.FullConfig) != 0 || len(s.Outbound) != 0 {
			t.Fatalf("native provider HY1 not adapted: %s", s.Unsupported)
		}
		o := object(t, s.SingBox)
		if o["auth_str"] != "password" || o["up_mbps"] != float64(20) || o["down_mbps"] != float64(50) {
			t.Fatal("HY1 auth or disclosed fallback lost")
		}
		if o["tls"].(map[string]any)["server_name"] != "edge.test" || !strings.Contains(strings.Join(s.Notes, " "), "пробном режиме") {
			t.Fatal("HY1 TLS identity/trial note lost")
		}
		if binary := os.Getenv("SINGBOX_BIN"); binary != "" {
			config, _ := json.Marshal(map[string]any{"outbounds": []json.RawMessage{s.SingBox}})
			path := filepath.Join(t.TempDir(), "hy1.json")
			if err := os.WriteFile(path, config, 0600); err != nil {
				t.Fatal(err)
			}
			if output, err := exec.Command(binary, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("pinned sing-box rejected native HY1 adapter: %s", output)
			}
		}
	}
	for _, text := range []string{
		strings.Replace(native, `"fingerprint":"chrome"`, `"pinnedPeerCertSha256":"`+strings.Repeat("01", 32)+`"`, 1),
		strings.Replace(native, `"auth":"password"`, `"auth":"password","unknown":"secret-value"`, 1),
		strings.Replace(native, `"network":"hysteria"`, `"network":"hysteria","finalmask":{"udp":[]}`, 1),
		`{"outbounds":[` + native + `,` + native + `]}`,
	} {
		s := one(t, text)
		if s.Unsupported == "" || strings.Contains(s.Unsupported, "secret-value") {
			t.Fatal("unfaithful HY1 conversion accepted or reason leaked input")
		}
	}
	// A failed candidate is a row, not a reason to discard a valid neighbour.
	items, err := links.Parse("[" + native + `,{"protocol":"unsupported-protocol","settings":{}}]`)
	if err != nil || len(items) != 2 || items[0].Unsupported != "" || items[1].Unsupported == "" {
		t.Fatal("mixed supported/unsupported rows lost")
	}
}

func TestHysteriaUnsupportedProviderParameters(t *testing.T) {
	for _, text := range []string{
		"hy2://password@example.test:443?security=none",
		"hysteria://password@example.test:443?security=reality",
		"hy2://password@example.test:443?security=tls&security=tls",
		"hy2://password@example.test:443?security=tls&obfs-extra=secret-value",
		"hy2://password@example.test:443?mport=443,5000-5100&hopInterval=1",
		"hy2://password@example.test:443?obfs=salamander&obfs-password=one&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"two"}}]}`),
		"hy2://password@example.test:443?fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"mask-password","unknown":"secret-value"}}]}`),
		"hy2://password@example.test:443?fm=" + url.QueryEscape(`{"udp":[{"type":"unknown-mask","settings":{}}]}`),
		"hy2://password@example.test:443?fm=" + url.QueryEscape(`{"quicParams":{"congestion":"bbr","unknown":true}}`),
		"hy2://password@example.test:443?fm=" + url.QueryEscape(`{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","interval":1,"remotePorts":"443,5000-5100"}}]}`),
		"hy2://password@example.test:443?fm=not-json",
	} {
		s := one(t, text)
		if s.Unsupported == "" {
			t.Fatal("incompatible/core-rejected form accepted")
		}
		if strings.Contains(s.Unsupported, "secret-value") || strings.Contains(s.Unsupported, "example.test") {
			t.Fatal("unsupported reason leaks provider data")
		}
	}
}

func TestHysteriaUnknownMetadataIsVisibleButNotFatal(t *testing.T) {
	for _, prefix := range []string{"hy2://password", "hysteria://password"} {
		text := prefix + "@example.test:443?security=tls&group=secret-value&display-color=secret-value"
		s := one(t, text)
		if s.Unsupported != "" {
			t.Fatalf("presentation metadata rejected: %s", s.Unsupported)
		}
		note := strings.Join(s.Notes, "\n")
		if !strings.Contains(note, "Параметр group:") || !strings.Contains(note, "Параметр display-color:") || strings.Contains(note, "secret-value") {
			t.Fatal("ignored metadata names not safely disclosed")
		}
		for i := 0; i < 10; i++ {
			if one(t, text).ID != s.ID {
				t.Fatal("metadata map iteration changed identity")
			}
		}
	}
	s := one(t, "hy2://password@example.test:443?pin-secret-value.invalid=secret-value")
	if !strings.HasPrefix(s.Unsupported, "Параметр неизвестный:") || strings.Contains(s.Unsupported, "secret-value") {
		t.Fatal("unsafe parameter name reflected")
	}
}

func TestHysteriaInvalidParameterNames(t *testing.T) {
	for _, test := range []struct{ text, key string }{
		{"hysteria://password@example.test:443?upmbps=bad-value", "upmbps"},
		{"hysteria://password@example.test:443?mport=443,444&hopInterval=bad-value", "hopInterval"},
		{"hy2://password@example.test:443?obfs=unknown-mask&obfs-password=secret-value", "obfs"},
		{"hy2://password@example.test:443?pinSHA256=bad-value", "pinSHA256"},
		{"hy2://password@example.test:443?fm=bad-value", "fm"},
		{"hy2://password@example.test:443?ca=secret-value", "ca"},
		{"hysteria://password@example.test:443?verification-mode=secret-value", "verification-mode"},
		{"hy2://password@example.test:443?minPacketSize=512", "minPacketSize"},
		{"hy2://password@example.test:443?disable_sni=true", "disable_sni"},
		{"hysteria://password@example.test:443?enable_tls=false", "enable_tls"},
		{"hysteria://password@example.test:443?fragment=1", "fragment"},
	} {
		s := one(t, test.text)
		if !strings.HasPrefix(s.Unsupported, "Параметр "+test.key+":") ||
			strings.Contains(s.Unsupported, "bad-value") || strings.Contains(s.Unsupported, "secret-value") {
			t.Fatalf("safe rejected parameter name missing for %s: %s", test.key, s.Unsupported)
		}
	}
}
