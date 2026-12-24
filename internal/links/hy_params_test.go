package links_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func hysteriaParameterFixture(scheme, format string, params url.Values) string {
	if format == "URI" {
		return scheme + "://password@example.test:443?" + params.Encode()
	}
	p := map[string]any{"type": scheme, "server": "example.test", "port": 443, "password": "password"}
	for key, values := range params {
		p[key] = values[0]
	}
	if format == "ClashJSON" {
		b, _ := json.Marshal(map[string]any{"proxies": []any{p}})
		return string(b)
	}
	text := "proxies:\n  - type: " + scheme + "\n    server: example.test\n    port: 443\n    password: password\n"
	for key, values := range params {
		b, _ := json.Marshal(values[0])
		text += "    " + key + ": " + string(b) + "\n"
	}
	return text
}

func TestHysteriaPCSRegression(t *testing.T) {
	pin := strings.Repeat("01", 32)
	for _, suffix := range []string{"", "&insecure=1"} {
		s := one(t, "hy2://password@example.test:443?pcs="+pin+suffix)
		if s.Unsupported != "" || s.Core != "xray" || s.Security != "tls-pin" {
			t.Fatalf("pcs did not enforce Xray full-certificate pin: core=%s security=%s unsupported=%s", s.Core, s.Security, s.Unsupported)
		}
		tls := object(t, s.Outbound)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
		if tls["pinnedPeerCertSha256"] != pin || tls["allowInsecure"] != nil {
			t.Fatal("full certificate pin lost or insecure overrode it")
		}
	}
}

func TestHysteriaParameterCompatibility(t *testing.T) {
	for _, scheme := range []string{"hy2", "hysteria"} {
		for _, param := range []struct {
			key, value string
			note       bool
		}{
			{"type", "hysteria", false}, {"type", "hysteria2", false}, {"type", "udp", false},
			{"type", "tcp", false}, {"type", "raw", false}, {"encryption", "none", false},
			{"obfs", "none", false}, {"udp", "1", false}, {"udp", "true", false},
			{"fastopen", "0", false}, {"fastopen", "1", false},
			{"keepalive", "30", true}, {"congestion_control", "bbr", true},
			{"connectionReceiveWindow", "1024", true}, {"hopInterval", "30", true},
			{"hop-interval", "30s", true}, {"idle", "60", true},
			{"initialStreamReceiveWindow", "1024", true}, {"maxStreamReceiveWindow", "2048", true},
			{"recv_window", "1024", true}, {"recv_window_conn", "2048", true},
			{"idle_timeout", "30", true}, {"max_idle_timeout", "60", true},
			{"keepalive", "10s", true}, {"streamReceiveWindow", "4096", true},
			{"unknown_cert", "", false}, {"ech", "", false}, {"vcn", "", false},
			{"fragment", "", false}, {"disable_sni", "", false}, {"pcs", "", false},
			{"flow", "", false}, {"host", "", false}, {"type", "", false},
			{"encryption", "", false}, {"mode", "", false}, {"tlsFuture", "", false},
			{"pinFuture", "", false}, {"enable_tls", "", false},
			{"connectionLabel", "presentation", true}, {"fastLabel", "presentation", true},
		} {
			for _, format := range []string{"URI", "ClashJSON", "ClashYAML"} {
				if format != "URI" && param.key == "type" {
					continue
				}
				t.Run(scheme+"/"+format+"/"+param.key+"="+param.value, func(t *testing.T) {
					s := one(t, hysteriaParameterFixture(scheme, format, url.Values{param.key: {param.value}}))
					if s.Unsupported != "" {
						t.Fatalf("compatible parameter rejected: %s", s.Unsupported)
					}
					if s.Security != "tls" || scheme == "hy2" && s.Core != "xray" {
						t.Fatal("neutral parameter changed TLS verification or default core")
					}
					if param.note && !strings.Contains(strings.Join(s.Notes, "\n"), "Параметр "+param.key+":") {
						t.Fatal("ignored parameter not disclosed")
					}
				})
			}
		}
	}
}

func TestHysteriaPCSFormatsAndConflicts(t *testing.T) {
	pin := strings.Repeat("01", 32)
	other := strings.Repeat("02", 32)
	for _, scheme := range []string{"hy2", "hysteria"} {
		for _, tc := range []struct {
			params url.Values
			bad    string
		}{
			{url.Values{"pcs": {pin}}, ""},
			{url.Values{"pcs": {pin}, "pinSHA256": {pin}}, ""},
			{url.Values{"pcs": {strings.ToUpper(pin)}, "pinSHA256": {base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x01", 32)))}}, ""},
			{url.Values{"pcs": {strings.TrimSuffix(strings.Repeat("01:", 32), ":")}, "pin-sha256": {pin}}, ""},
			{url.Values{"pcs": {pin}, "insecure": {"1"}}, ""},
			{url.Values{"pcs": {pin}, "pinSHA256": {other}}, "pcs"},
			{url.Values{"pcs": {"private-bad-value"}}, "pcs"},
			{url.Values{"pinSHA256": {pin}, "pin-sha256": {other}}, "pin-sha256"},
			{url.Values{"ech": {"private-bad-value"}}, "ech"},
			{url.Values{"vcn": {"private-bad-value/"}}, "vcn"},
			{url.Values{"disable_sni": {"true"}}, "disable_sni"},
			{url.Values{"enable_tls": {"false"}}, "enable_tls"},
			{url.Values{"udp": {"0"}}, "udp"},
			{url.Values{"type": {"ws"}}, "type"},
			{url.Values{"type": {"grpc"}}, "type"},
			{url.Values{"encryption": {"aes"}}, "encryption"},
			{url.Values{"obfs": {"unknown"}}, "obfs"},
			{url.Values{"fragment": {"1"}}, "fragment"},
			{url.Values{"new_cert_policy": {"private-bad-value"}}, "new_cert_policy"},
			{url.Values{"PCS": {pin}}, "PCS"},
		} {
			bad := tc.bad
			if scheme == "hysteria" && tc.params.Get("pcs") != "" {
				bad = "pcs"
			}
			for _, format := range []string{"URI", "ClashJSON", "ClashYAML"} {
				// Clash type selects the protocol, not the URI transport hint;
				// HY1's native Clash obfs field is a password, not a method.
				if format != "URI" && (tc.params.Has("type") || scheme == "hysteria" && tc.params.Has("obfs")) {
					continue
				}
				t.Run(scheme+"/"+format+"/"+tc.params.Encode(), func(t *testing.T) {
					text := hysteriaParameterFixture(scheme, format, tc.params)
					s := one(t, text)
					if bad == "" {
						if s.Unsupported != "" {
							t.Fatalf("valid pin rejected: %s", s.Unsupported)
						}
						if s.Core != "xray" || s.Security != "tls-pin" {
							t.Fatal("pin did not force Xray trust")
						}
						tls := object(t, s.Outbound)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
						if tls["pinnedPeerCertSha256"] != pin || tls["allowInsecure"] != nil {
							t.Fatal("pin not enforced")
						}
					} else if !strings.HasPrefix(s.Unsupported, "Параметр "+bad+":") {
						t.Fatalf("expected named rejection %s: %s", bad, s.Unsupported)
					}
					if strings.Contains(s.Unsupported, "private-bad-value") || strings.Contains(s.Unsupported, pin) || strings.Contains(s.Unsupported, other) {
						t.Fatal("rejection leaked value")
					}
				})
			}
		}
	}
}

func TestHysteriaClashTypedParameters(t *testing.T) {
	for _, kind := range []string{"hysteria", "hysteria2"} {
		for _, tc := range []struct {
			field string
			value any
			bad   bool
		}{
			{"udp", true, false}, {"udp", false, true}, {"udp", 1, false}, {"udp", 0, true},
			{"ech", true, true}, {"ech", map[string]any{"enabled": true}, true},
			{"keepalive", 30, false}, {"disable_sni", false, false},
		} {
			p := map[string]any{"type": kind, "server": "example.test", "port": 443, "password": "password", tc.field: tc.value}
			b, _ := json.Marshal(map[string]any{"proxies": []any{p}})
			s := one(t, string(b))
			if tc.bad != (s.Unsupported != "") {
				t.Fatalf("typed %s=%v: %s", tc.field, tc.value, s.Unsupported)
			}
		}
	}
}

func TestHysteriaNativeJSONPinAliasesRejected(t *testing.T) {
	for _, kind := range []string{"hysteria", "hysteria2"} {
		for _, container := range []string{"root", "tls", "settings", "streamSettings", "tlsSettings", "hysteriaSettings"} {
			for _, key := range []string{"pcs", "pinSHA256", "pin-sha256", "pCs"} {
				var o map[string]any
				if kind == "hysteria2" {
					o = map[string]any{"type": kind, "server": "example.test", "server_port": 443, "password": "password", "tls": map[string]any{"enabled": true}}
				} else {
					o = map[string]any{"protocol": kind, "settings": map[string]any{"version": 1, "address": "example.test", "port": 443}, "streamSettings": map[string]any{"network": "hysteria", "security": "tls", "hysteriaSettings": map[string]any{"version": 1, "auth": "password"}, "tlsSettings": map[string]any{}}}
				}
				target := o
				switch container {
				case "tls", "settings", "streamSettings":
					if o[container] == nil {
						o[container] = map[string]any{}
					}
					target = o[container].(map[string]any)
				case "tlsSettings", "hysteriaSettings":
					if o["streamSettings"] == nil {
						o["streamSettings"] = map[string]any{}
					}
					st := o["streamSettings"].(map[string]any)
					if st[container] == nil {
						st[container] = map[string]any{}
					}
					target = st[container].(map[string]any)
				}
				target[key] = strings.Repeat("01", 32)
				b, _ := json.Marshal(o)
				for _, wrap := range []bool{false, true} {
					text := string(b)
					if wrap {
						text = `{"outbounds":[` + text + `]}`
					}
					s := one(t, text)
					if !strings.HasPrefix(s.Unsupported, "Параметр "+key+":") {
						t.Fatalf("ignored native %s/%s/%s: %s", kind, container, key, s.Unsupported)
					}
				}
			}
		}
	}
}

func TestHysteriaNativeStandardPinsPreserved(t *testing.T) {
	pin := strings.Repeat("01", 32)
	xray := `{"protocol":"hysteria","settings":{"version":2,"address":"example.test","port":443},"streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"password"},"tlsSettings":{"pinnedPeerCertSha256":"` + pin + `","allowInsecure":true}}}`
	s := one(t, xray)
	if s.Unsupported != "" || s.Security != "tls-pin" || strings.Contains(string(s.Outbound), "allowInsecure") {
		t.Fatal("native Xray pin overridden")
	}
	sing := `{"type":"hysteria2","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true,"certificate_public_key_sha256":["` + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x01", 32))) + `"]}}`
	s = one(t, sing)
	if s.Unsupported != "" || !strings.Contains(string(s.SingBox), "certificate_public_key_sha256") {
		t.Fatal("native SPKI pin changed")
	}
}

func TestHysteriaFinalMaskIntervalCompatibility(t *testing.T) {
	hop := `{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","interval":15,"remotePorts":"443,444"}}]}`
	salamander := `{"udp":[{"type":"salamander","settings":{"password":"password"}}]}`
	for _, tc := range []struct {
		mask, interval string
		bad            bool
	}{
		{hop, "15", false}, {hop, "30", true}, {hop, "1", true},
		{salamander, "30", false}, {salamander, "not-a-duration", false},
	} {
		s := one(t, "hy2://password@example.test:443?fm="+url.QueryEscape(tc.mask)+"&hopInterval="+url.QueryEscape(tc.interval))
		if tc.bad != (s.Unsupported != "") {
			t.Fatalf("mask interval validation: %s", s.Unsupported)
		}
		if !tc.bad && tc.mask == hop && !strings.Contains(string(s.Outbound), `"interval":15`) {
			t.Fatal("active hop interval lost")
		}
		if !tc.bad && tc.mask == salamander && !strings.Contains(strings.Join(s.Notes, "\n"), "Параметр hopInterval:") {
			t.Fatal("unused interval not disclosed")
		}
	}
}

func TestHysteriaNativeEmptyPinAliases(t *testing.T) {
	for _, version := range []int{1, 2} {
		for _, core := range []string{"xray", "singbox"} {
			containers := []string{"root", "tls"}
			if core == "xray" {
				containers = []string{"root", "settings", "streamSettings", "tlsSettings", "hysteriaSettings"}
			}
			for _, container := range containers {
				for _, key := range []string{"pcs", "pinSHA256", "pin-sha256", "pCs"} {
					var o map[string]any
					var target map[string]any
					if core == "xray" {
						o = map[string]any{"protocol": "hysteria", "settings": map[string]any{"version": version, "address": "example.test", "port": 443}, "streamSettings": map[string]any{"network": "hysteria", "security": "tls", "hysteriaSettings": map[string]any{"version": version, "auth": "password"}, "tlsSettings": map[string]any{}}}
						target = o
						if container == "settings" || container == "streamSettings" {
							target = o[container].(map[string]any)
						}
						if container == "tlsSettings" || container == "hysteriaSettings" {
							target = o["streamSettings"].(map[string]any)[container].(map[string]any)
						}
					} else {
						kind := "hysteria2"
						if version == 1 {
							kind = "hysteria"
						}
						o = map[string]any{"type": kind, "server": "example.test", "server_port": 443, "password": "password", "auth_str": "password", "up_mbps": 20, "down_mbps": 50, "tls": map[string]any{"enabled": true}}
						// Use each protocol's own native credential field.
						if version == 1 {
							delete(o, "password")
						} else {
							delete(o, "auth_str")
						}
						target = o
						if container == "tls" {
							target = o["tls"].(map[string]any)
						}
					}
					target[key] = ""
					b, _ := json.Marshal(o)
					for _, wrap := range []bool{false, true} {
						text := string(b)
						if wrap {
							text = `{"outbounds":[` + text + `]}`
						}
						s := one(t, text)
						if s.Unsupported != "" {
							t.Fatalf("empty native alias %s/%d/%s/%s: %s", core, version, container, key, s.Unsupported)
						}
						for _, normalized := range [][]byte{s.Outbound, s.SingBox, s.FullConfig} {
							if strings.Contains(string(normalized), `"`+key+`":`) {
								t.Fatal("empty alias was not removed")
							}
						}
					}
				}
			}
		}
	}
	for _, value := range []any{nil, false, map[string]any{}, []any{}} {
		o := map[string]any{"type": "hysteria2", "server": "example.test", "server_port": 443, "password": "password", "tls": map[string]any{"enabled": true, "pcs": value}}
		b, _ := json.Marshal(o)
		s := one(t, string(b))
		if !strings.HasPrefix(s.Unsupported, "Параметр pcs:") {
			t.Fatal("non-string native alias ignored")
		}
	}
	for _, version := range []int{1, 2} {
		for _, value := range []string{"", strings.Repeat("01", 32)} {
			b, _ := json.Marshal(map[string]any{"protocol": "hysteria", "settings": map[string]any{"version": version, "address": "example.test", "port": 443}, "streamSettings": map[string]any{"network": "hysteria", "security": "tls", "hysteriaSettings": map[string]any{"version": version, "auth": "password"}, "tlsSettings": map[string]any{"allowInsecure": true, "pcs": value}}})
			s := one(t, string(b))
			if value == "" && s.Unsupported != "" {
				t.Fatal("empty native pcs blocked explicit insecure adapter")
			}
			if value != "" && !strings.HasPrefix(s.Unsupported, "Параметр pcs:") {
				t.Fatal("insecure fallback hid pcs rejection")
			}
		}
	}
}
