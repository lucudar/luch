package links_test

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestReview033FullConfigDetourTrust(t *testing.T) {
	for _, selected := range []string{"ca", "name", "pin"} {
		for _, detour := range []string{"insecure", "name", "pin"} {
			for _, mixedCase := range []bool{false, true} {
				t.Run(selected+"/"+detour+map[bool]string{false: "/canonical", true: "/case"}[mixedCase], func(t *testing.T) {
					trust := func(mode string) map[string]any {
						tls := map[string]any{"serverName": "edge.test"}
						if mode != "ca" {
							tls["allowInsecure"] = true
						}
						if mode == "name" {
							tls["verifyPeerCertByName"] = "edge.test"
						}
						if mode == "pin" {
							tls["pinnedPeerCertSha256"] = strings.Repeat("01", 32)
						}
						if mixedCase {
							upper := make(map[string]any, len(tls))
							for k, v := range tls {
								upper[strings.ToUpper(k)] = v
							}
							tls = upper
						}
						return tls
					}
					first := nativeTLS033Fixture(t, trust(selected), false)
					second := nativeTLS033Fixture(t, trust(detour), false)
					var retained map[string]any
					if err := json.Unmarshal([]byte(second), &retained); err != nil {
						t.Fatal(err)
					}
					retained["tag"] = "detour"
					secondJSON, _ := json.Marshal(retained)
					second = string(secondJSON)
					if mixedCase {
						first = strings.ReplaceAll(strings.ReplaceAll(first, "streamSettings", "StreamSettings"), "tlsSettings", "TLSSettings")
						second = strings.ReplaceAll(strings.ReplaceAll(second, "streamSettings", "StreamSettings"), "tlsSettings", "TLSSettings")
					}
					s := one(t, `{"outbounds":[`+first+`,`+second+`]}`)
					if detour == "insecure" {
						if s.Unsupported == "" {
							t.Fatal("unconstrained insecure detour reported supported")
						}
						if !bytes.Contains(bytes.ToLower(s.FullConfig), []byte(`"allowinsecure":true`)) {
							t.Fatal("unsupported detour was silently changed to CA trust")
						}
					} else if s.Unsupported != "" || s.Core != "xray" {
						t.Fatalf("constrained detour rejected: %s %s", s.Core, s.Unsupported)
					} else if bytes.Contains(bytes.ToLower(s.FullConfig), []byte(`"allowinsecure":true`)) {
						t.Fatal("obsolete insecure flag retained beside an enforced constraint")
					}
				})
			}
		}
	}
}

func TestReview033NativeNameMetadataCase(t *testing.T) {
	for _, full := range []bool{false, true} {
		for _, insecure := range []bool{false, true} {
			raw := nativeTLS033Fixture(t, map[string]any{"VerifyPeerCertByName": "edge.test", "ALLOWINSECURE": insecure}, full)
			// The native core's decoder is case insensitive for all TLS containers.
			raw = strings.ReplaceAll(strings.ReplaceAll(raw, "streamSettings", "StreamSettings"), "tlsSettings", "TLSSettings")
			s := one(t, raw)
			if s.Unsupported != "" || s.Security != "tls" || !strings.Contains(strings.Join(s.Notes, " "), "verifyPeerCertByName") {
				t.Fatalf("native name metadata missing: %s %s %v", s.Security, s.Unsupported, s.Notes)
			}
			if !bytes.Contains(s.Outbound, []byte(`"VerifyPeerCertByName":"edge.test"`)) {
				t.Fatal("native name constraint lost")
			}
		}
	}
}

func TestReview033HY2InsecureBoundaries(t *testing.T) {
	for _, flag := range []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"} {
		for _, constraint := range []string{"", "pinSHA256", "vcn"} {
			for _, extension := range []string{"ech", "bounded-gecko", "default-gecko"} {
				t.Run(flag+"/"+constraint+"/"+extension, func(t *testing.T) {
					q := url.Values{flag: {"1"}}
					switch constraint {
					case "pinSHA256":
						q.Set(constraint, strings.Repeat("01", 32))
					case "vcn":
						q.Set(constraint, "edge.test")
					}
					if extension == "ech" {
						q.Set("ech", panel033ECH)
					} else {
						q.Set("obfs", "gecko")
						q.Set("obfs-password", "own-mask")
						if extension == "bounded-gecko" {
							q.Set("minPacketSize", "512")
							q.Set("maxPacketSize", "1200")
						}
					}
					s := one(t, "hy2://own-password@example.test:443?"+q.Encode())
					bad := ""
					if constraint == "" && extension != "default-gecko" {
						bad = map[string]string{"ech": "ech", "bounded-gecko": "maxPacketSize"}[extension]
					} else if constraint != "" && extension == "default-gecko" {
						bad = map[string]string{"pinSHA256": "pinSHA256", "vcn": "vcn"}[constraint]
					}
					if bad != "" {
						if !strings.HasPrefix(s.Unsupported, "Параметр "+bad+":") {
							t.Fatalf("missing named refusal: %s", s.Unsupported)
						}
						return
					}
					if s.Unsupported != "" {
						t.Fatal(s.Unsupported)
					}
					if constraint != "" {
						out := object(t, s.Outbound)
						tls := out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
						if constraint == "pinSHA256" && tls["pinnedPeerCertSha256"] == nil || constraint == "vcn" && tls["verifyPeerCertByName"] == nil {
							t.Fatal("explicit trust constraint lost")
						}
						if extension == "ech" && tls["echConfigList"] != panel033ECH {
							t.Fatal("ECH lost alongside trust constraint")
						}
						if bytes.Contains(s.Outbound, []byte(`"allowInsecure":true`)) {
							t.Fatal("explicit trust bypassed")
						}
					} else {
						var out map[string]any
						if s.Core != "singbox" || json.Unmarshal(s.SingBox, &out) != nil || out["obfs"].(map[string]any)["type"] != "gecko" {
							t.Fatal("existing default Gecko fallback changed")
						}
					}
				})
			}
		}
	}
}
