package subs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"luch/internal/model"
)

const subscriptionECH033 = "AGP+DQBfAAAgACCAQhOPJcGjCf80R8JHWXTRr5wwZjJYSZ2ykY/mU9J0BAAkAAEAAQABAAIAAQADAAIAAQACAAIAAgADAAMAAQADAAIAAwADABBwdWJsaWMtbmFtZS50ZXN0AAA="

// Exercise the actual refresh seam, not just a decoder. Every rejected peer
// remains a row and appears in the value-free refresh summary.
func TestPanel033SubscriptionRefresh(t *testing.T) {
	pinA, pinB := strings.Repeat("01", 32), strings.Repeat("02", 32)
	for _, tc := range []struct {
		name, bad string
		q         url.Values
	}{
		{"pin-list", "", url.Values{"pinSHA256": {pinA + "," + pinB}, "insecure": {"1"}}},
		{"name", "", url.Values{"vcn": {"localhost"}}},
		{"name-insecure", "", url.Values{"vcn": {"localhost"}, "insecure": {"1"}}},
		{"ech", "", url.Values{"ech": {subscriptionECH033}}},
		{"gecko", "", url.Values{"obfs": {"gecko"}, "obfs-password": {"own-mask"}, "minPacketSize": {"512"}, "maxPacketSize": {"1200"}}},
		{"ech-gecko-pin-list", "", url.Values{"ech": {subscriptionECH033}, "pinSHA256": {pinA + "," + pinB}, "obfs": {"gecko"}, "obfs-password": {"own-mask"}, "minPacketSize": {"512"}, "maxPacketSize": {"1200"}}},
		{"congestion", "", url.Values{"congestion": {"bbr"}}},
		{"pin-name-conflict", "vcn", url.Values{"pinSHA256": {pinA}, "vcn": {"localhost"}, "insecure": {"1"}}},
		{"malformed-pin", "pinSHA256", url.Values{"pinSHA256": {pinA + ",private-value"}}},
		{"malformed-name", "vcn", url.Values{"vcn": {"private-value/"}}},
		{"dns-ech-boundary", "ech", url.Values{"ech": {"private-value+https://example.test/dns-query"}}},
		{"malformed-ech", "ech", url.Values{"ech": {"private-value"}}},
		{"gecko-invalid-bounds", "maxPacketSize", url.Values{"obfs": {"gecko"}, "obfs-password": {"own-mask"}, "minPacketSize": {"1200"}, "maxPacketSize": {"512"}}},
		{"unknown-trust", "newPublicKey", url.Values{"newPublicKey": {"private-value"}}},
		{"non-bbr", "congestion", url.Values{"congestion": {"private-value"}}},
	} {
		for _, format := range []string{"URI", "base64", "ClashJSON", "ClashYAML"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				body := "hysteria2://fixture-password@example.test:443?" + tc.q.Encode()
				switch format {
				case "base64":
					body = base64.StdEncoding.EncodeToString([]byte(body))
				case "ClashJSON", "ClashYAML":
					peer := map[string]any{"name": "Own panel fixture", "type": "hysteria2", "server": "example.test", "port": 443, "password": "fixture-password"}
					for key, values := range tc.q {
						peer[key] = values[0]
					}
					doc := map[string]any{"proxies": []any{peer}}
					var raw []byte
					var err error
					if format == "ClashJSON" {
						raw, err = json.Marshal(doc)
					} else {
						raw, err = yaml.Marshal(doc)
					}
					if err != nil {
						t.Fatal(err)
					}
					body = string(raw)
				}
				source := testServer(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) })
				_, rows, _, err := Fetch(context.Background(), model.Subscription{ID: "same-subscription", URL: source.URL}, "")
				if err != nil || len(rows) != 1 {
					t.Fatalf("refresh discarded peer: rows=%d error=%v", len(rows), err)
				}
				row := rows[0]
				if tc.bad != "" {
					if !strings.HasPrefix(row.Unsupported, "Параметр "+tc.bad+":") {
						t.Fatalf("named refusal lost: %s", row.Unsupported)
					}
				} else {
					if row.Unsupported != "" || row.Core != "xray" {
						t.Fatalf("supported panel peer rejected: core=%s %s", row.Core, row.Unsupported)
					}
					if bytes.Contains(row.Outbound, []byte("allowInsecure")) {
						t.Fatal("explicit trust migrated to disabled TLS verification")
					}
					if tc.q.Get("pinSHA256") != "" && !bytes.Contains(row.Outbound, []byte(`"pinnedPeerCertSha256":"`+pinA+`,`+pinB+`"`)) {
						t.Fatal("pin list lost or changed schema")
					}
					if tc.q.Get("vcn") != "" && !bytes.Contains(row.Outbound, []byte(`"verifyPeerCertByName":"localhost"`)) {
						t.Fatal("verification name lost")
					}
					if tc.q.Get("ech") != "" && !bytes.Contains(row.Outbound, []byte(`"echConfigList":`)) {
						t.Fatal("ECH lost")
					}
					if tc.q.Get("congestion") != "" && !strings.Contains(strings.Join(row.Notes, "\n"), "congestion") {
						t.Fatal("ignored performance hint not disclosed")
					}
				}
				summary := Summary(rows)
				if tc.bad != "" && !strings.Contains(summary, "[параметр "+tc.bad+"]") {
					t.Fatal("summary lost rejected parameter name")
				}
				for _, private := range []string{"private-value", "fixture-password", "example.test", pinA, subscriptionECH033} {
					if strings.Contains(summary, private) {
						t.Fatal("refresh summary exposed provider values")
					}
				}
			})
		}
	}
}

func TestPanel033StreamSubscriptionRefresh(t *testing.T) {
	for _, protocol := range []string{"vless", "trojan"} {
		for _, key := range []string{"pcs", "vcn", "ech", "pqv"} {
			for _, invalid := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/invalid=%v", protocol, key, invalid), func(t *testing.T) {
					q := url.Values{"security": {"tls"}}
					switch key {
					case "pcs":
						q.Set(key, strings.Repeat("01", 32))
						q.Set("insecure", "1")
					case "vcn":
						q.Set(key, "localhost")
						q.Set("insecure", "1")
					case "ech":
						q.Set(key, subscriptionECH033)
					case "pqv":
						q.Set("security", "reality")
						q.Set("pbk", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)))
						q.Set(key, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 1952)))
					}
					if invalid {
						q.Set(key, "private-value/")
					}
					body := protocol + "://11111111-1111-4111-8111-111111111111@example.test:443?" + q.Encode()
					source := testServer(t, func(w http.ResponseWriter, r *http.Request) {
						fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(body)))
					})
					_, rows, _, err := Fetch(context.Background(), model.Subscription{ID: "same", URL: source.URL}, "")
					if err != nil || len(rows) != 1 {
						t.Fatalf("refresh discarded peer: rows=%d error=%v", len(rows), err)
					}
					row := rows[0]
					if invalid {
						if !strings.Contains(row.Unsupported, "Параметр "+key+":") {
							t.Fatalf("missing named refusal: %s", row.Unsupported)
						}
					} else if row.Unsupported != "" || row.Core != "xray" || bytes.Contains(row.Outbound, []byte("allowInsecure")) {
						t.Fatalf("explicit trust changed or rejected: core=%s %s", row.Core, row.Unsupported)
					}
					if strings.Contains(Summary(rows), "private-value") {
						t.Fatal("summary exposed provider value")
					}
				})
			}
		}
	}
}
