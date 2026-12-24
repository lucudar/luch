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
)

func TestNativeSingCommonOutbounds(t *testing.T) {
	hostkey := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(append([]byte{0, 0, 0, 11}, []byte("ssh-ed25519")...), append([]byte{0, 0, 0, 32}, make([]byte, 32)...)...))
	fixtures := []string{
		`{"type":"ssh","server":"example.test","user":"user","password":"password","host_key":["` + hostkey + `"]}`,
		`{"type":"hysteria2","server":"example.test","server_ports":"5000:5100","password":"password","tls":{"enabled":true}}`,
		"ssh://user:password@example.test:22?host_key=" + url.QueryEscape(hostkey),
		`{"type":"ssh","server":"example.test","server_port":22,"user":"user","password":"password","host_key":["` + hostkey + `"]}`,
		`{"type":"vless","server":"example.test","server_port":443,"uuid":"` + uuid + `","tls":{"enabled":true}}`,
		`{"type":"vmess","server":"example.test","server_port":443,"uuid":"` + uuid + `","security":"auto","tls":{"enabled":true}}`,
		`{"type":"trojan","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true}}`,
		`{"type":"socks","server":"example.test","server_port":1080,"version":"5","username":"user","password":"password"}`,
		`{"type":"http","server":"example.test","server_port":443,"username":"user","password":"password","tls":{"enabled":true}}`,
		"hy2://password@example.test:443?bbr_profile=conservative",
		"hy2://password@example.test:443?up=20&down=50&insecure=1",
		"proxies:\n- {type: hysteria, server: example.test, port: 443, auth: 'AAECAwQ=', up: 20, down: 50}",
	}
	for _, text := range fixtures {
		s := one(t, text)
		if s.Protocol == "ssh" && object(t, s.SingBox)["server_port"] != float64(22) {
			t.Fatal("SSH default port not normalized")
		}
		if !parsedUsable(s) || s.Core != "singbox" {
			t.Fatalf("native fixture unexpectedly unsupported: %s", s.Unsupported)
		}
		if binary := os.Getenv("SINGBOX_BIN"); binary != "" {
			b, _ := json.Marshal(map[string]any{"outbounds": []json.RawMessage{s.SingBox}})
			path := filepath.Join(t.TempDir(), "sing.json")
			if os.WriteFile(path, b, 0600) != nil {
				t.Fatal("write config")
			}
			if output, err := exec.Command(binary, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("native sing fixture rejected: %s", output)
			}
		}
	}
	s := one(t, fixtures[len(fixtures)-1])
	o := object(t, s.SingBox)
	if o["auth"] != "AAECAwQ=" || o["auth_str"] != nil {
		t.Fatal("Clash binary auth corrupted")
	}
}

func TestNativePinAndServiceOnlyIsolation(t *testing.T) {
	pin := strings.Repeat("01", 32)
	x := `{"protocol":"trojan","settings":{"address":"example.test","port":443,"password":"password"},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true,"pinnedPeerCertSha256":"` + pin + `"}}}`
	for _, text := range []string{x, `{"inbounds":[],"outbounds":[` + x + `]}`} {
		s := one(t, text)
		if s.Unsupported != "" || s.Core != "xray" || s.Security != "tls-pin" || len(s.Notes) == 0 || strings.Contains(string(s.Outbound), "allowInsecure") || strings.Contains(string(s.FullConfig), "allowInsecure") {
			t.Fatal("native pin trust not explicit or insecure cancelled pin")
		}
	}
	for _, text := range []string{
		`{"outbounds":[{"type":"direct"}],"route":{"final":"direct"},"inbounds":[{"type":"mixed"}]}`,
		`{"outbounds":[],"route":{},"experimental":{"cache_file":{"path":"secret"}}}`,
		`{"endpoints":[{"type":"wireguard","private_key":"secret"}],"inbounds":[{"type":"mixed"}]}`,
	} {
		items, err := links.Parse(text)
		if err != nil || len(items) != 1 || items[0].Unsupported == "" || len(items[0].FullConfig) > 0 {
			t.Fatal("service-only/endpoint config lost or retained unsafe envelope")
		}
	}
	spki := base64.StdEncoding.EncodeToString(make([]byte, 32))
	s := one(t, `{"type":"anytls","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true,"insecure":true,"certificate_public_key_sha256":["`+spki+`"]}}`)
	if len(s.Notes) < 2 || s.Security != "tls-insecure" {
		t.Fatal("SPKI replaces PKI disclosure missing")
	}
	s = one(t, `{"type":"anytls","server":"example.test","server_port":443,"password":"password","tls":{"enabled":true,"certificate_public_key_sha256":["`+spki+`"]}}`)
	if len(s.Notes) == 0 {
		t.Fatal("SPKI trust semantics not disclosed")
	}
	// HY1 explicitly supplied zero is a missing cap, not an unusable core config.
	s = one(t, `{"type":"hysteria","server":"example.test","server_port":443,"auth_str":"password","up_mbps":0,"down_mbps":0,"tls":{"enabled":true,"insecure":true}}`)
	o := object(t, s.SingBox)
	if o["up_mbps"] != float64(20) || o["down_mbps"] != float64(50) || len(s.Notes) < 2 {
		t.Fatal("HY1 auto cap/insecure warnings not explicit")
	}
}

func TestAliasConflictsRemainDeterministicAndUnsupported(t *testing.T) {
	for _, text := range []string{
		"hy2://password@example.test:443?mport=5000-5100&ports=6000-6100",
		"hysteria://example.test:443?auth=password&mport=5000-5100&ports=6000-6100",
		"proxies:\n- {type: anytls, server: example.test, port: 443, password: password, sni: first.test, servername: second.test}",
	} {
		first := one(t, text)
		if first.Unsupported == "" {
			t.Fatal("conflicting aliases silently accepted")
		}
		for i := 0; i < 25; i++ {
			if one(t, text).ID != first.ID {
				t.Fatal("Clash alias order makes ID unstable")
			}
		}
	}
}
