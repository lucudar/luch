package links_test

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// Public ECHConfigList from the official generator, no private key.
const panel033ECH = "AGb+DQBiAAAgACBHVejo91/TJmS9p69/FcrkwwXFqPzi5nRt2y1/0G9ragAkAAEAAQABAAIAAQADAAIAAQACAAIAAgADAAMAAQADAAIAAwADABNwdWJsaWMuZXhhbXBsZS50ZXN0AAA="

func TestHYPanel033URI(t *testing.T) {
	a, b := strings.Repeat("01", 32), strings.Repeat("02", 32)
	for _, tc := range []struct {
		name string
		q    url.Values
		bad  string
	}{
		{"pins", url.Values{"pinSHA256": {b + "," + a}}, ""},
		{"mixed pins", url.Values{"pinSHA256": {a + "," + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x02", 32)))}}, ""},
		{"duplicate pins", url.Values{"pinSHA256": {a + "," + a}}, ""},
		{"pin aliases same set", url.Values{"pinSHA256": {a + "," + b}, "pin-sha256": {b + "," + a}}, ""},
		{"pin aliases conflict", url.Values{"pinSHA256": {a + "," + b}, "pcs": {a}}, "pcs"},
		{"pcs stays single", url.Values{"pcs": {a + "," + b}}, "pcs"},
		{"empty member", url.Values{"pinSHA256": {a + ","}}, "pinSHA256"},
		{"bad member", url.Values{"pinSHA256": {a + ",secret-invalid"}}, "pinSHA256"},
		{"SPKI prefix not full leaf", url.Values{"pinSHA256": {"sha256/secret-invalid"}}, "pinSHA256"},
		{"vcn", url.Values{"vcn": {"localhost"}}, ""},
		{"vcn list", url.Values{"sni": {"front.test"}, "vcn": {"localhost, example.test"}}, ""},
		{"explicit name plus leaf pin", url.Values{"pinSHA256": {a}, "vcn": {"localhost"}}, "vcn"},
		{"explicit name plus pcs", url.Values{"pcs": {a}, "vcn": {"localhost"}}, "vcn"},
		{"empty name member", url.Values{"vcn": {"localhost,"}}, "vcn"},
		{"name URL", url.Values{"vcn": {"https://secret-invalid"}}, "vcn"},
		{"name duplicate query", url.Values{"vcn": {"localhost", "example.test"}}, "vcn"},
		{"ech inline", url.Values{"ech": {panel033ECH}}, ""},
		{"ech DNS boundary", url.Values{"ech": {"localhost+https://127.0.0.1/dns-query"}}, "ech"},
		{"ech invalid base64", url.Values{"ech": {"secret-invalid"}}, "ech"},
		{"ech truncated", url.Values{"ech": {panel033ECH[:len(panel033ECH)-4]}}, "ech"},
		{"gecko", url.Values{"obfs": {"gecko"}, "obfs-password": {"own-mask"}, "minPacketSize": {"512"}, "maxPacketSize": {"1200"}}, ""},
		{"gecko no password", url.Values{"obfs": {"gecko"}, "minPacketSize": {"512"}, "maxPacketSize": {"1200"}}, "obfs"},
		{"gecko zero", url.Values{"obfs": {"gecko"}, "obfs-password": {"own-mask"}, "minPacketSize": {"0"}, "maxPacketSize": {"1200"}}, "minPacketSize"},
		{"gecko reversed", url.Values{"obfs": {"gecko"}, "obfs-password": {"own-mask"}, "minPacketSize": {"1200"}, "maxPacketSize": {"512"}}, "maxPacketSize"},
		{"gecko too large", url.Values{"obfs": {"gecko"}, "obfs-password": {"own-mask"}, "minPacketSize": {"512"}, "maxPacketSize": {"2049"}}, "maxPacketSize"},
		{"unscoped bound", url.Values{"maxPacketSize": {"1200"}}, "maxPacketSize"},
		{"salamander bound", url.Values{"obfs": {"salamander"}, "obfs-password": {"own-mask"}, "minPacketSize": {"512"}}, "minPacketSize"},
		{"singbox delegation name", url.Values{"bbr_profile": {"balanced"}, "vcn": {"localhost"}}, "vcn"},
		{"singbox delegation ech", url.Values{"bbr_profile": {"balanced"}, "ech": {panel033ECH}}, "ech"},
		{"unknown trust", url.Values{"newPublicKey": {"secret-invalid"}}, "newPublicKey"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := one(t, "hy2://own-password@example.test:443?"+tc.q.Encode())
			if tc.bad != "" {
				if !strings.Contains(s.Unsupported, tc.bad) || strings.Contains(s.Unsupported, "secret-invalid") {
					t.Fatalf("expected value-free named %s rejection, got %q", tc.bad, s.Unsupported)
				}
				return
			}
			if s.Unsupported != "" || s.Core != "xray" {
				t.Fatalf("required panel field rejected: %s core=%s", s.Unsupported, s.Core)
			}
			out := object(t, s.Outbound)
			stream := out["streamSettings"].(map[string]any)
			tls := stream["tlsSettings"].(map[string]any)
			if tc.q.Get("pinSHA256") != "" {
				pin, ok := tls["pinnedPeerCertSha256"].(string)
				if !ok || pin == "" || strings.Contains(pin, "=") {
					t.Fatalf("pins must be Xray comma hex scalar: %#v", tls)
				}
			}
			if tc.q.Get("vcn") != "" && tls["verifyPeerCertByName"] == nil {
				t.Fatal("name constraint lost")
			}
			if tc.q.Get("ech") != "" && tls["echConfigList"] != panel033ECH {
				t.Fatal("ECH config lost")
			}
			if tc.q.Get("obfs") == "gecko" {
				mask := stream["finalmask"].(map[string]any)["udp"].([]any)[0].(map[string]any)
				if mask["type"] != "salamander" || mask["settings"].(map[string]any)["packetSize"] != "512-1200" {
					t.Fatalf("incorrect Gecko wire mode: %#v", mask)
				}
			}
		})
	}
	t.Run("existing Gecko defaults delegation", func(t *testing.T) {
		s := one(t, "hy2://own-password@example.test:443?obfs=gecko&obfs-password=own-mask")
		if s.Unsupported != "" || s.Core != "singbox" {
			t.Fatalf("existing native Gecko defaults path changed: core=%s unsupported=%s", s.Core, s.Unsupported)
		}
		out := object(t, s.SingBox)
		if out["obfs"].(map[string]any)["type"] != "gecko" {
			t.Fatal("Gecko must not be silently converted to Salamander")
		}
	})
}

func TestHYPanel033CongestionAlias(t *testing.T) {
	for _, scheme := range []string{"hysteria", "hy2"} {
		for _, key := range []string{"congestion", "congestion_control"} {
			for _, value := range []string{"", "bbr", "reno", "secret-invalid"} {
				t.Run(scheme+"/"+key+"/"+value, func(t *testing.T) {
					s := one(t, scheme+"://own-password@example.test:443?"+url.Values{key: {value}}.Encode())
					if value == "" || value == "bbr" {
						if s.Unsupported != "" {
							t.Fatal(s.Unsupported)
						}
						if value != "" && !strings.Contains(strings.Join(s.Notes, " "), key) {
							t.Fatal("missing named neutral performance note")
						}
					} else if !strings.Contains(s.Unsupported, key) || strings.Contains(s.Unsupported, value) {
						t.Fatalf("missing named value-free rejection: %q", s.Unsupported)
					}
				})
			}
		}
	}
}

func TestHYPanel033HY1StillRejectsPanelTrust(t *testing.T) {
	for _, q := range []url.Values{
		{"pinSHA256": {strings.Repeat("01", 32) + "," + strings.Repeat("02", 32)}},
		{"pcs": {strings.Repeat("01", 32)}},
		{"vcn": {"localhost"}},
		{"ech": {panel033ECH}},
	} {
		s := one(t, "hysteria://own-password@example.test:443?"+q.Encode())
		if s.Unsupported == "" {
			t.Fatalf("HY1 must not silently lose trust: %v", q)
		}
	}
}
