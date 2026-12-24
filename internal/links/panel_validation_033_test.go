package links_test

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestPanel033SharedValidation(t *testing.T) {
	for _, protocol := range []string{"hy2", "vless", "trojan"} {
		for _, tc := range []struct {
			name, key, value string
			valid            bool
		}{
			{"names", "vcn", "LOCALHOST, localhost,127.0.0.1,::1", true},
			{"empty-name", "vcn", "localhost,", false},
			{"bad-label", "vcn", "-bad.test", false},
			{"invalid-ip", "vcn", "::bad::", false},
			{"too-many-names", "vcn", strings.Repeat("localhost,", 64) + "localhost", false},
			{"ech-inline", "ech", panelECHConfig, true},
			{"ech-wrong-length", "ech", base64.StdEncoding.EncodeToString([]byte{0, 4, 0xfe, 0x0d, 0, 1, 0}), false},
			{"ech-truncated-entry", "ech", base64.StdEncoding.EncodeToString([]byte{0, 5, 0xfe, 0x0d, 0, 2, 0}), false},
			{"ech-empty-entry", "ech", base64.StdEncoding.EncodeToString([]byte{0, 4, 0xfe, 0x0d, 0, 0}), false},
			{"ech-unsupported-only", "ech", base64.StdEncoding.EncodeToString([]byte{0, 5, 0, 0, 0, 1, 0}), false},
			{"ech-too-long", "ech", strings.Repeat("A", 87384), false},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				q := url.Values{"security": {"tls"}, tc.key: {tc.value}}
				raw := panelURI(protocol, q)
				if protocol == "hy2" {
					raw = "hy2://own-password@example.test:443?" + q.Encode()
				}
				s := one(t, raw)
				if tc.valid {
					if s.Unsupported != "" || s.Core != "xray" {
						t.Fatalf("supported shared control rejected: %s", s.Unsupported)
					}
				} else if !strings.Contains(s.Unsupported, "Параметр "+tc.key+":") {
					t.Fatalf("missing named rejection: %s", s.Unsupported)
				}
			})
		}
	}
}
