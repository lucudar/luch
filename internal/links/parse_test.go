package links_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/links"
	"luch/internal/model"
)

const uuid = "00000000-0000-4000-8000-000000000001"
const realityKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func one(t *testing.T, text string) model.Server {
	t.Helper()
	out, err := links.Parse(text)
	if err != nil || len(out) != 1 {
		t.Fatalf("expected one server; count=%d, error=%v", len(out), err)
	}
	if out[0].ID == "" || out[0].Name == "" {
		t.Fatal("missing stable ID or display name")
	}
	return out[0]
}

func object(t *testing.T, b json.RawMessage) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal("invalid generated JSON")
	}
	return v
}

func supportedFixtures() map[string]string {
	return map[string]string{
		"vless tcp":         "vless://" + uuid + "@example.test:443?security=tls&sni=edge.test#Node",
		"vless reality":     "vless://" + uuid + "@example.test:443?security=reality&sni=edge.test&pbk=" + realityKey + "&sid=1234&flow=xtls-rprx-vision",
		"vless ws":          "vless://" + uuid + "@example.test:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=edge.test",
		"vless grpc":        "vless://" + uuid + "@example.test:443?security=tls&type=grpc&serviceName=service&authority=edge.test&mode=multi",
		"vless xhttp":       "vless://" + uuid + "@example.test:443?security=tls&type=xhttp&path=%2Fx&mode=auto&extra=%7B%22noGRPCHeader%22%3Atrue%7D",
		"vless httpupgrade": "vless://" + uuid + "@example.test:443?security=tls&type=httpupgrade&path=%2Fup&host=edge.test",
		"vless hysteria":    "vless://" + uuid + "@example.test:443?security=tls&type=hysteria",
		"vmess":             "vmess://" + b64(`{"v":"2","add":"example.test","port":"443","id":"`+uuid+`","aid":"0","scy":"auto","net":"ws","type":"none","tls":"tls","path":"/ws","host":"edge.test","ps":"VMess"}`),
		"trojan":            "trojan://p%40ss%3Aword@example.test:443?type=ws&path=%2Fws&sni=edge.test",
		"ss sip002":         "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:password")) + "@example.test:8388#SS",
		"ss legacy":         "ss://" + b64("chacha20-ietf-poly1305:password@example.test:8388") + "#Legacy",
		"ss plain":          "ss://aes-256-gcm:p%40ss%3Aword@example.test:8388",
		"ss xchacha":        "ss://xchacha20-ietf-poly1305:password@example.test:8388",
		"ss2022 aes128":     "ss://2022-blake3-aes-128-gcm:AQEBAQEBAQEBAQEBAQEBAQ%3D%3D@example.test:8388",
		"ss2022 aes256":     "ss://2022-blake3-aes-256-gcm:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE%3D@example.test:8388",
		"ss2022 chacha":     "ss://2022-blake3-chacha20-poly1305:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE%3D@example.test:8388",
		"socks":             "socks5://user:p%40ss@[::1]:1080#Local",
		"http":              "http://user:password@example.test:8080",
		"https":             "https://user:password@example.test:8443",
		"hy2":               "hy2://p%40ss@example.test:443?sni=edge.test",
		"hysteria2":         "hysteria2://user:password@example.test?sni=edge.test",
	}
}

func TestSupportedFormats(t *testing.T) {
	for name, text := range supportedFixtures() {
		t.Run(name, func(t *testing.T) {
			s := one(t, text)
			if s.Unsupported != "" {
				t.Fatalf("unexpected unsupported reason: %s", s.Unsupported)
			}
			if s.Address == "" || s.Port < 1 || !json.Valid(s.Outbound) {
				t.Fatal("missing endpoint or outbound")
			}
			if s.ID != one(t, text).ID {
				t.Fatal("unstable ID")
			}
		})
	}
}

func TestFieldsNotOnlyRecognition(t *testing.T) {
	s := one(t, "trojan://p%40ss%3Aword@example.test:443?security=tls&sni=edge.test&type=ws&host=cdn.test&path=%2Fws%3Farg%3Da%26b%3Dc#%D0%A2%D0%B5%D1%81%D1%82")
	out := object(t, s.Outbound)
	ep := out["settings"].(map[string]any)
	if ep["password"] != "p@ss:word" || s.Name != "Тест" {
		t.Fatal("password or display name corrupted")
	}
	stream := out["streamSettings"].(map[string]any)
	ws := stream["wsSettings"].(map[string]any)
	if ws["path"] != "/ws?arg=a&b=c" || ws["headers"].(map[string]any)["Host"] != "cdn.test" {
		t.Fatal("WebSocket fields corrupted")
	}
	if stream["tlsSettings"].(map[string]any)["serverName"] != "edge.test" {
		t.Fatal("TLS SNI missing")
	}
	s = one(t, "vless://"+uuid+"@example.test:443?security=reality&pbk="+realityKey+"&sid=ab12&spx=%2Fprobe&fp=chrome&sni=edge.test")
	reality := object(t, s.Outbound)["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	if reality["publicKey"] != realityKey || reality["shortId"] != "ab12" || reality["spiderX"] != "/probe" {
		t.Fatal("Reality fields corrupted")
	}
	s = one(t, "hy2://user:p%40ss@example.test:443?sni=edge.test")
	h := object(t, s.Outbound)["streamSettings"].(map[string]any)["hysteriaSettings"].(map[string]any)
	if h["auth"] != "user:p@ss" || h["version"] != float64(2) {
		t.Fatal("Hysteria auth corrupted")
	}
}

func TestEnvelopeAndDeeplinks(t *testing.T) {
	link := "trojan://p%26ss@example.test:443?type=ws&path=%2Fws%3Fa%3D1%26b%3D2#Node"
	for _, text := range []string{
		"\ufeff# title\r\n" + link + "\r\n",
		b64(link), base64.RawStdEncoding.EncodeToString([]byte(link)),
		base64.RawURLEncoding.EncodeToString([]byte(link)),
		b64(link)[:20] + "\n" + b64(link)[20:],
		"incy://add/" + link, "happ://import/" + link,
		"incy://import/" + b64(link),
		"incy://import/" + url.PathEscape(link),
		"incy://import?data=" + url.QueryEscape(b64(link)),
	} {
		s := one(t, text)
		if s.Unsupported != "" {
			t.Fatalf("plain wrapper rejected: %s", s.Unsupported)
		}
		if s.Address != "example.test" {
			t.Fatal("wrapper lost endpoint")
		}
		out := object(t, s.Outbound)
		if out["settings"].(map[string]any)["password"] != "p&ss" {
			t.Fatal("wrapper decoded escaping twice")
		}
		ws := out["streamSettings"].(map[string]any)["wsSettings"].(map[string]any)
		if ws["path"] != "/ws?a=1&b=2" {
			t.Fatal("wrapper corrupted nested query escaping")
		}
	}
	for _, text := range []string{"happ://crypt/opaque", "happ://crypt3/opaque", "incy://crypt1/opaque", "incy://connect", "incy://routing/add/opaque", "incy://import/https://example.test/private-token"} {
		s := one(t, text)
		if s.Unsupported == "" || len(s.Outbound) != 0 {
			t.Fatal("encrypted/command/remote import must not be executed or treated as server")
		}
	}
}

func TestMixedAndUnsupportedRetained(t *testing.T) {
	input := strings.Join([]string{
		"# comment", "trojan://password@example.test:443",
		"wireguard://secret@example.test:1234",
		"vless://" + uuid + "@example.test:443?security=xtls",
		"vless://" + uuid + "@example.test:443?type=kcp",
		"ss://aes-128-gcm:password@example.test:8388?plugin=obfs-local",
		"hy2://password@example.test:443?obfs=unsupported&obfs-password=secret",
		"vless://" + uuid + "@example.test:443?security=reality",
		"vmess://not-base64!", "trojan://password@example.test:99999",
	}, "\n")
	items, err := links.Parse(input)
	if err != nil || len(items) != 9 {
		t.Fatalf("mixed import count=%d, err=%v", len(items), err)
	}
	if items[0].Unsupported != "" {
		t.Fatal("valid neighbour lost")
	}
	for _, s := range items[1:] {
		if s.Unsupported == "" {
			t.Fatal("unsupported entry silently accepted")
		}
	}
}

func TestClash(t *testing.T) {
	input := `# complete Clash profile
mixed-port: 7890
proxies:
  - name: Reality
    type: vless
    server: example.test
    port: 443
    uuid: ` + uuid + `
    tls: true
    servername: edge.test
    client-fingerprint: chrome
    reality-opts: { public-key: ` + realityKey + `, short-id: ab12 }
  - name: WS
    type: vmess
    server: example.test
    port: 443
    uuid: ` + uuid + `
    cipher: auto
    tls: true
    network: ws
    ws-opts: { path: /socket, headers: { Host: cdn.test } }
  - name: HY
    type: hysteria2
    server: example.test
    port: 443
    password: synthetic-password
    sni: edge.test
  - name: Unknown retained
    type: tuic
    server: example.test
    port: 443
    password: synthetic-password
  - name: Plugin
    type: ss
    server: example.test
    port: 8388
    cipher: aes-128-gcm
    password: synthetic-password
    plugin: obfs
proxy-groups: []
`
	items, err := links.Parse(input)
	if err != nil || len(items) != 5 {
		t.Fatalf("Clash count=%d, err=%v", len(items), err)
	}
	for i, s := range items {
		if (i < 3) != (s.Unsupported == "") {
			t.Fatalf("Clash support mismatch at index %d", i)
		}
	}
	if items[0].Security != "reality" || items[1].Transport != "ws" || items[2].Protocol != "hysteria2" {
		t.Fatal("Clash metadata lost")
	}
}

func TestJSONPreservation(t *testing.T) {
	full := `{"remarks":"Full","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"example.test","port":443,"id":"` + uuid + `","encryption":"none"}},{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[]},"dns":{"servers":["localhost"]},"inbounds":[]}`
	s := one(t, full)
	if s.Unsupported != "" || string(s.FullConfig) != full || s.Protocol != "vless" || s.Name != "Full" {
		t.Fatal("full configuration not preserved")
	}
	if s.Address != "example.test" || s.Port != 443 {
		t.Fatal("full-config endpoint missing")
	}
	items, err := links.Parse("[" + full + "," + full + "]")
	if err != nil || len(items) != 2 {
		t.Fatal("full-config array not imported")
	}
	if one(t, `{"outbounds":[{"protocol":"tuic","settings":{}}]}`).Unsupported == "" {
		t.Fatal("unknown full-config outbound accepted")
	}
	if one(t, `{"outbounds":[{"protocol":"freedom"}]}`).Unsupported == "" {
		t.Fatal("direct-only config claimed as proxy")
	}
	if one(t, `{"outbounds":[]}`).Unsupported == "" {
		t.Fatal("empty full config claimed as proxy")
	}
}

func TestLegacyJSONAndClashVariants(t *testing.T) {
	legacy := `{"protocol":"vless","settings":{"vnext":[{"address":"example.test","port":443,"users":[{"id":"` + uuid + `","encryption":"none"}]}]}}`
	s := one(t, legacy)
	if s.Unsupported != "" || string(s.Outbound) != legacy || s.Address != "example.test" {
		t.Fatal("legacy single-endpoint outbound must be kept for xrayconf normalization")
	}
	for _, input := range []string{
		`{"protocol":"http","settings":{"servers":[{"address":"example.test","port":80},{"address":"other.test","port":80}]}}`,
		`{"protocol":"socks","settings":{"servers":[{"address":"example.test","port":1080,"users":[{"user":"a"},{"user":"b"}]}]}}`,
		`{"protocol":"freedom"}`,
		`{"protocol":"vless","settings":{"address":"example.test","port":443},"streamSettings":{"network":"kcp"}}`,
		`{"protocol":"hysteria","settings":{"version":1,"address":"example.test","port":443}}`,
	} {
		if one(t, input).Unsupported == "" {
			t.Fatal("unsupported JSON marked as usable")
		}
	}
	for _, protocol := range []string{"vless", "vmess", "trojan", "ss", "socks5", "http", "hy2"} {
		input := `"proxies" :
  - name: Fixture
    type: ` + protocol + `
    server: "::1"
    port: 443
    uuid: ` + uuid + `
    username: synthetic-user
    password: synthetic-password
`
		if protocol == "ss" {
			input += "    cipher: aes-128-gcm\n"
		}
		if one(t, input).Unsupported != "" {
			t.Fatalf("Clash variant unexpectedly unsupported: %s", protocol)
		}
	}
	if one(t, `{"proxies":[{"name":"JSON YAML","type":"http","server":"example.test","port":8080}]}`).Unsupported != "" {
		t.Fatal("JSON-compatible Clash document rejected")
	}
}

func TestUnsupportedSemanticOptions(t *testing.T) {
	for _, input := range []string{
		"hy2://password@example.test:443?obfs-unknown=sensitive-token",
		"ss://aes-128-gcm:password@example.test:8388?unknown=sensitive-token",
	} {
		s := one(t, input)
		if s.Unsupported == "" || strings.Contains(s.Unsupported, "sensitive-token") {
			t.Fatal("unknown protocol-specific query silently dropped or leaked")
		}
	}
	for _, tail := range []string{
		"security=reality&type=ws&pbk=" + realityKey,
		"type=xhttp&mode=unknown",
		"flow=unsupported",
		"type=hysteria&security=none",
		"security=tls&ech=unsupported",
		"type=ws&ed=2048",
		"type=xhttp&extra=%7Bbroken",
		"type=tcp&headerType=http",
	} {
		if one(t, "vless://"+uuid+"@example.test:443?"+tail).Unsupported == "" {
			t.Fatal("semantic option silently discarded or unsupported combination accepted")
		}
	}
	for _, text := range []string{
		"proxies:\n  - type: trojan\n    server: example.test\n    port: 443\n",
		"proxies:\n  - type: vless\n    server: example.test\n    port: 443\n",
		"proxies:\n  - type: vmess\n    uuid: synthetic-id\n    server: example.test\n    port: 443\n    alterId: 1\n",
		"proxies:\n  - type: vmess\n    uuid: synthetic-id\n    server: example.test\n    port: 443\n    network: ws\n    ws-opts: {headers: {Cookie: synthetic-cookie}}\n",
		"proxies:\n  - type: vmess\n    uuid: synthetic-id\n    server: example.test\n    port: 443\n    network: ws\n    ws-opts: {max-early-data: 2048}\n",
	} {
		if one(t, text).Unsupported == "" {
			t.Fatal("unsupported Clash configuration accepted")
		}
	}
}

func TestSafeErrorsAndLimits(t *testing.T) {
	secret := "private-token-uuid-password"
	for _, text := range []string{"", "unknown " + secret, `{"bad":"` + secret, "proxies: [broken " + secret, strings.Repeat("x", (8<<20)+1)} {
		_, err := links.Parse(text)
		if err == nil {
			t.Fatal("invalid envelope accepted")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("error leaks input")
		}
	}
	for _, text := range []string{
		"trojan://" + secret + "@example.test:999999?token=" + secret,
		"incy://crypt1/" + secret,
		"vless://" + secret + "@example.test:443?security=unknown",
	} {
		s := one(t, text)
		if s.Unsupported == "" || strings.Contains(s.Unsupported, secret) || strings.Contains(s.Unsupported, "example.test") {
			t.Fatal("unsafe unsupported reason")
		}
	}
	_, err := links.Parse(strings.Repeat("trojan://password@example.test:443\n", 10001))
	if err == nil {
		t.Fatal("server count limit missing")
	}
	s := "trojan://password@example.test:443"
	for i := 0; i < 8; i++ {
		s = b64(s)
	}
	if _, err := links.Parse(s); err == nil {
		t.Fatal("wrapper depth limit missing")
	}
}

// Run with XRAY_BIN=/path/to/xray to check every emitted outbound against the
// pinned core. This starts only config validation; it does not contact a server.
func TestXrayConfigurationValidation(t *testing.T) {
	binary := os.Getenv("XRAY_BIN")
	if binary == "" {
		t.Skip("XRAY_BIN not provided")
	}
	for name, text := range supportedFixtures() {
		t.Run(name, func(t *testing.T) {
			s := one(t, text)
			config := map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": []json.RawMessage{s.Outbound}}
			b, _ := json.Marshal(config)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal("cannot write synthetic config")
			}
			if err := exec.Command(binary, "run", "-test", "-config", path).Run(); err != nil {
				t.Fatalf("Xray rejected synthetic fixture %s", name)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	for _, text := range supportedFixtures() {
		f.Add(text)
	}
	for _, text := range singFixtures() {
		f.Add(text)
	}
	for _, text := range insecureFixtures() {
		f.Add(text)
	}
	for _, text := range []string{"incy://crypt1/opaque", "proxies: []", `{"outbounds":[]}`, "\x00\xff", "", "aGVsbG8="} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 100000 {
			t.Skip()
		}
		_, _ = links.Parse(text)
	})
}
