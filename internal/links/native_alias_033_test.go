package links_test

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNativeXrayPanelAliases033(t *testing.T) {
	for _, full := range []bool{false, true} {
		for _, container := range []string{"outbound", "settings", "streamSettings", "tlsSettings", "realitySettings"} {
			for _, alias := range []string{"pcs", "pinSHA256", "pin-sha256", "vcn", "ech", "pqv", "VCN"} {
				for _, empty := range []bool{false, true} {
					t.Run(strings.Join([]string{container, alias, map[bool]string{false: "nonempty", true: "empty"}[empty], map[bool]string{false: "outbound", true: "full"}[full]}, "/"), func(t *testing.T) {
						settings := map[string]any{"address": "example.test", "port": 443, "password": "own-password"}
						tls := map[string]any{"serverName": "example.test"}
						reality := map[string]any{}
						stream := map[string]any{"network": "tcp", "security": "tls", "tlsSettings": tls, "realitySettings": reality}
						out := map[string]any{"protocol": "trojan", "settings": settings, "streamSettings": stream}
						target := map[string]map[string]any{"outbound": out, "settings": settings, "streamSettings": stream, "tlsSettings": tls, "realitySettings": reality}[container]
						value := "private-value"
						if empty {
							value = ""
						}
						target[alias] = value
						var doc any = out
						if full {
							// Also inspect non-selected outbounds: native core
							// JSON must not silently discard a trust restriction.
							doc = map[string]any{"outbounds": []any{map[string]any{
								"protocol": "trojan", "settings": map[string]any{"address": "control.test", "port": 443, "password": "own-password"},
								"streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{"serverName": "control.test"}},
							}, out}}
						}
						raw, _ := json.Marshal(doc)
						s := one(t, string(raw))
						if empty {
							if s.Unsupported != "" || strings.Contains(string(s.Outbound)+string(s.FullConfig), `"`+alias+`":`) {
								t.Fatalf("empty URI alias not safely stripped: %s", s.Unsupported)
							}
						} else if !strings.Contains(s.Unsupported, "Параметр "+alias+":") || strings.Contains(s.Unsupported, "private-value") {
							t.Fatalf("core would ignore non-native trust alias, need named rejection: %s", s.Unsupported)
						}
					})
				}
			}
		}
	}
}

func TestNativeXrayPanelAliasesIgnorePayload033(t *testing.T) {
	raw := `{"protocol":"trojan","settings":{"address":"example.test","port":443,"password":"own-password"},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"example.test"},"wsSettings":{"path":"/ech/vcn/pcs","headers":{"ech":"own-header","vcn":"own-header","pcs":"own-header"}}}}`
	s := one(t, raw)
	if s.Unsupported != "" || !strings.Contains(string(s.Outbound), `"ech":"own-header"`) {
		t.Fatal("native guard must not inspect arbitrary headers or path payloads")
	}
	// Native sing-box ECH is an object in a different schema, not a URI
	// alias inside Xray JSON. This control tests schema isolation only.
	native := `{"type":"hysteria2","server":"example.test","server_port":443,"password":"own-password","tls":{"enabled":true,"server_name":"example.test","ech":{"enabled":false}}}`
	s = one(t, native)
	if s.Unsupported != "" || s.Core != "singbox" || !strings.Contains(string(s.SingBox), `"ech":{"enabled":false}`) {
		t.Fatal("Xray URI-alias guard touched native sing-box ECH schema")
	}
}
