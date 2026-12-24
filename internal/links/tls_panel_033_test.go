package links_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const panelECHConfig = "AGP+DQBfAAAgACCAQhOPJcGjCf80R8JHWXTRr5wwZjJYSZ2ykY/mU9J0BAAkAAEAAQABAAIAAQADAAIAAQACAAIAAgADAAMAAQADAAIAAwADABBwdWJsaWMtbmFtZS50ZXN0AAA="

func TestPanelTLS033Mapping(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	pqv := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 1952))
	for _, protocol := range []string{"vless", "trojan"} {
		for _, tc := range []struct {
			key, value, field, want, security string
		}{
			{"pcs", pin, "pinnedPeerCertSha256", pin, "tls"},
			{"vcn", "LOCALHOST, other.test", "verifyPeerCertByName", "localhost,other.test", "tls"},
			{"ech", panelECHConfig, "echConfigList", panelECHConfig, "tls"},
			{"pqv", pqv, "mldsa65Verify", pqv, "reality"},
		} {
			t.Run(protocol+"/"+tc.key, func(t *testing.T) {
				q := url.Values{"security": {tc.security}, tc.key: {tc.value}, "sni": {"localhost"}}
				if tc.security == "reality" {
					q.Set("pbk", realityKey)
				}
				s := one(t, panelURI(protocol, q))
				if s.Unsupported != "" || s.Core != "xray" || len(s.SingBox) != 0 {
					t.Fatalf("alias rejected or moved cores: %s (%s)", s.Unsupported, s.Core)
				}
				st := object(t, s.Outbound)["streamSettings"].(map[string]any)
				container := st["tlsSettings"]
				if tc.security == "reality" {
					container = st["realitySettings"]
				}
				if container.(map[string]any)[tc.field] != tc.want {
					t.Fatal("panel alias did not map to exact scalar native field")
				}
				if tc.key == "pcs" && s.Security != "tls-pin" {
					t.Fatal("pin trust policy not visible")
				}
			})
		}
	}
}

func TestPanelTLS033NamedFailures(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for _, protocol := range []string{"vless", "trojan"} {
		for _, tc := range []struct {
			tail, key string
		}{
			{"pcs=private-value", "pcs"},
			{"vcn=private-value%2Fbad", "vcn"},
			{"ech=private-value", "ech"},
			{"pqv=private-value", "pqv"},
			{"pcs=" + pin + "&vcn=private-value", "vcn"},
			{"pcs=" + pin + "&security=none", "pcs"},
			{"vcn=localhost&security=reality&pbk=" + realityKey, "vcn"},
			{"ech=" + url.QueryEscape(panelECHConfig) + "&insecure=1", "ech"},
			{"ech=https%3A%2F%2Fprivate-value%2Fdns-query", "ech"},
			{"vcn=localhost&vcn=localhost", "vcn"},
			{"pcs=&pcs=" + pin, "pcs"},
			{"ech=&ech=private-value", "ech"},
			{"pqv=&pqv=private-value", "pqv"},
			{"vcn=localhost&sni=localhost&peer=private-value", "peer"},
			{"vcn=localhost&insecure=false&allowInsecure=true", "insecure"},
			{"vcn=localhost&insecure=&insecure=true", "insecure"},
			{"vcn=localhost&insecure=private-value", "insecure"},
			{"vcn=localhost&type=tcp&type=ws", "type"},
			{"vcn=localhost&flow=&flow=private-value", "flow"},
		} {
			t.Run(protocol+"/"+tc.tail[:min(28, len(tc.tail))], func(t *testing.T) {
				s := one(t, panelURI(protocol, nil)+"?security=tls&"+tc.tail)
				// Some cases deliberately repeat security; this is itself a
				// named failure, never first-value-wins.
				key := tc.key
				if strings.Contains(tc.tail, "security=") {
					key = "security"
				}
				if !strings.HasPrefix(s.Unsupported, "Параметр "+key+":") || strings.Contains(s.Unsupported, "private-value") {
					t.Fatalf("named value-free refusal missing: %s", s.Unsupported)
				}
				if len(s.SingBox) != 0 || s.Security == "tls-insecure" {
					t.Fatal("rejected trust policy routed insecure")
				}
			})
		}
	}
}

func TestPanelTLS033UnknownExtensionsRemainVisible(t *testing.T) {
	for _, q := range []url.Values{
		{"security": {"tls"}, "ech": {"private-value"}, "x-extension": {"", "private-value"}, "z-extension": {"private-value"}},
		{"security": {"tls"}, "vcn": {"localhost"}, "x-extension": {"", "private-value"}, "z-extension": {"private-value"}},
	} {
		s := one(t, panelURI("vless", q))
		all := s.Unsupported + "\n" + strings.Join(s.Notes, "\n")
		for _, key := range []string{"x-extension", "z-extension"} {
			if !strings.Contains(all, "Параметр "+key+":") {
				t.Fatalf("extension hidden: %s", all)
			}
		}
		if strings.Contains(all, "private-value") {
			t.Fatal("diagnostic leaked parameter value")
		}
	}
}

func TestPanelTLS033TransportRulesUnchanged(t *testing.T) {
	for _, transport := range []url.Values{
		{"type": {"tcp"}, "headerType": {"none"}},
		{"type": {"ws"}, "host": {"edge.test"}, "path": {"/own-path"}},
		{"type": {"httpupgrade"}, "host": {"edge.test"}, "path": {"/own-path"}},
		{"type": {"grpc"}, "serviceName": {"own-service"}, "authority": {"edge.test"}, "mode": {"multi"}},
		{"type": {"xhttp"}, "mode": {"stream-up"}, "host": {"edge.test"}, "path": {"/own"}, "extra": {`{"scMaxEachPostBytes":1000000}`}},
		{"type": {"hysteria2"}, "auth": {"own-password"}},
	} {
		for _, protocol := range []string{"vless", "trojan"} {
			q := transport
			q.Set("security", "tls")
			q.Set("sni", "localhost")
			control := one(t, panelURI(protocol, q))
			q.Set("vcn", "localhost")
			changed := one(t, panelURI(protocol, q))
			q.Del("vcn")
			if control.Unsupported != "" || changed.Unsupported != "" {
				t.Fatalf("valid transport changed: %s / %s", control.Unsupported, changed.Unsupported)
			}
			out := object(t, changed.Outbound)
			delete(out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any), "verifyPeerCertByName")
			if !reflect.DeepEqual(out, object(t, control.Outbound)) {
				t.Fatal("panel alias changed unrelated transport fields")
			}
		}
	}
	for _, tail := range []string{"type=tcp&headerType=http", "type=xhttp&mode=invalid", "type=xhttp&extra=bad", "type=unknown", "flow=invalid"} {
		s := one(t, panelURI("vless", nil)+"?security=tls&vcn=localhost&"+tail)
		if s.Unsupported == "" {
			t.Fatal("panel alias cleared unrelated transport rejection")
		}
	}
}

func TestPanelTLS033ExplicitTrustOverridesInsecure(t *testing.T) {
	for _, key := range []string{"pcs", "vcn"} {
		value := "localhost"
		if key == "pcs" {
			value = strings.Repeat("ab", 32)
		}
		for _, insecure := range []string{"insecure", "allowInsecure"} {
			s := one(t, panelURI("vless", url.Values{"security": {"tls"}, key: {value}, insecure: {"true"}}))
			if s.Unsupported != "" || s.Core != "xray" || len(s.SingBox) != 0 || s.Security == "tls-insecure" || bytes.Contains(s.Outbound, []byte("allowInsecure")) {
				t.Fatalf("explicit trust downgraded: %s", s.Unsupported)
			}
			encoded, _ := json.Marshal(s.Notes)
			if bytes.Contains(encoded, []byte("отключена")) {
				t.Fatal("secure explicit trust mislabeled insecure")
			}
		}
	}
}

func panelURI(protocol string, q url.Values) string {
	user := uuid
	if protocol == "trojan" {
		user = "own-panel-password"
	}
	raw := protocol + "://" + user + "@127.0.0.1:443"
	if len(q) > 0 {
		raw += "?" + q.Encode()
	}
	return raw
}
