package links_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func nativeTLS033Fixture(t *testing.T, tls map[string]any, full bool) string {
	t.Helper()
	out := map[string]any{
		"protocol": "trojan", "settings": map[string]any{"address": "example.test", "port": 443, "password": "own-native-fixture-password"},
		"streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": tls},
	}
	var value any = out
	if full {
		value = map[string]any{"outbounds": []any{out}}
	}
	b, _ := json.Marshal(value)
	return string(b)
}

func TestNativeTLSConstraints033(t *testing.T) {
	pin := strings.Repeat("01", 32)
	for _, full := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			tls  map[string]any
			bad  bool
			mode string
		}{
			{"name", map[string]any{"verifyPeerCertByName": "edge.test"}, false, "tls"},
			{"name-insecure", map[string]any{"verifyPeerCertByName": "edge.test", "allowInsecure": true}, false, "tls"},
			{"pin", map[string]any{"pinnedPeerCertSha256": pin, "allowInsecure": true}, false, "tls-pin"},
			{"pin-list", map[string]any{"pinnedPeerCertSha256": pin + "," + strings.Repeat("02", 32), "allowInsecure": true}, false, "tls-pin"},
			{"pin-name", map[string]any{"pinnedPeerCertSha256": pin, "verifyPeerCertByName": "edge.test"}, true, ""},
			{"pin-name-insecure", map[string]any{"pinnedPeerCertSha256": pin, "verifyPeerCertByName": "edge.test", "allowInsecure": true}, true, ""},
			{"pin-name-native-case", map[string]any{"PINNEDPEERCERTSHA256": pin, "VerifyPeerCertByName": "edge.test", "allowInsecure": true}, true, ""},
		} {
			t.Run(tc.name+"/"+map[bool]string{false: "outbound", true: "full"}[full], func(t *testing.T) {
				s := one(t, nativeTLS033Fixture(t, tc.tls, full))
				if tc.bad {
					if !strings.HasPrefix(s.Unsupported, "Параметр verifyPeerCertByName:") || strings.Contains(s.Unsupported, "edge.test") || strings.Contains(s.Unsupported, pin) {
						t.Fatalf("lost or unsafe named trust-conflict rejection: %s", s.Unsupported)
					}
					return
				}
				if s.Unsupported != "" || s.Core != "xray" || s.Security != tc.mode {
					t.Fatalf("native constraint changed core/trust: %s/%s %s", s.Core, s.Security, s.Unsupported)
				}
				if bytes.Contains(s.Outbound, []byte(`"allowInsecure":true`)) || bytes.Contains(s.FullConfig, []byte(`"allowInsecure":true`)) {
					t.Fatal("explicit native certificate restriction was bypassed by insecure")
				}
				if tc.mode == "tls" && !bytes.Contains(s.Outbound, []byte("verifyPeerCertByName")) {
					t.Fatal("native verification name disappeared")
				}
			})
		}
	}
	// A secondary outbound must not hide a pin/name conflict in FullConfig.
	valid := nativeTLS033Fixture(t, map[string]any{"serverName": "example.test"}, false)
	conflict := nativeTLS033Fixture(t, map[string]any{"pinnedPeerCertSha256": pin, "verifyPeerCertByName": "edge.test"}, false)
	s := one(t, `{"outbounds":[`+valid+`,`+conflict+`]}`)
	if !strings.HasPrefix(s.Unsupported, "Параметр verifyPeerCertByName:") {
		t.Fatal("secondary native outbound lost explicit name restriction")
	}
}
