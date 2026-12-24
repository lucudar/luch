package singconf

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/model"
)

func input() Input {
	return Input{Server: model.Server{
		Core: model.CoreSingbox, Address: "vpn.example", Port: 443,
		SingBox: json.RawMessage(`{"type":"hysteria","server":"vpn.example","server_port":443,"auth_str":"fixture-secret","tls":{"enabled":true}}`),
	}, SocksPort: 10819, User: "fixture-user", Pass: "fixture-pass"}
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func output(t *testing.T, in Input) (map[string]any, map[string]any) {
	t.Helper()
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	conf := decode(t, b)
	return conf, conf["outbounds"].([]any)[0].(map[string]any)
}

func TestIsolatedLocalAdapter(t *testing.T) {
	in := input()
	c, out := output(t, in)
	if c["log"].(map[string]any)["disabled"] != true || out["tag"] != "luch-sing-proxy" {
		t.Fatal("adapter policy not owned")
	}
	listeners := c["inbounds"].([]any)
	if len(listeners) != 1 {
		t.Fatal("unexpected listeners")
	}
	listener := listeners[0].(map[string]any)
	if listener["type"] != "socks" || listener["listen"] != "127.0.0.1" ||
		len(listener["users"].([]any)) != 1 {
		t.Fatal("exposed or unauthenticated adapter")
	}
	if out["up_mbps"] != float64(20) || out["down_mbps"] != float64(50) {
		t.Fatal("HY1 requires conservative announced fallback")
	}
	tls := out["tls"].(map[string]any)
	if tls["enabled"] != true || tls["insecure"] != nil {
		t.Fatal("TLS silently weakened")
	}
	in.LogPath = "/tmp/owned-engine.log"
	c, _ = output(t, in)
	if c["log"].(map[string]any)["output"] != in.LogPath {
		t.Fatal("lost engine log path")
	}
}

func TestBandwidthPriority(t *testing.T) {
	in := input()
	in.Server.SingBox = json.RawMessage(`{"type":"hysteria","server":"vpn.example","server_port":443,"up_mbps":12,"down":"25 Mbps","tls":{"enabled":true}}`)
	_, out := output(t, in)
	if out["up_mbps"] != float64(12) || out["down"] != "25 Mbps" {
		t.Fatal("lost provider hint")
	}
	in.Settings.HyUpMbps, in.Settings.HyDownMbps = 8, 16
	_, out = output(t, in)
	if out["up_mbps"] != float64(8) || out["down_mbps"] != float64(16) || out["down"] != nil {
		t.Fatal("user settings not first")
	}
	in = input()
	in.Server.SingBox = json.RawMessage(`{"type":"hysteria2","server":"vpn.example","server_port":443,"password":"fixture","tls":{"enabled":true}}`)
	_, out = output(t, in)
	if out["up_mbps"] != nil || out["down_mbps"] != nil {
		t.Fatal("HY2 default must not enable Brutal")
	}
	in.Settings.HyUpMbps = 7
	_, out = output(t, in)
	if out["up_mbps"] != float64(7) {
		t.Fatal("lost HY2 explicit bandwidth")
	}
}

func TestTunPreResolvedAndBound(t *testing.T) {
	in := input()
	in.Settings.Mode = "tun"
	in.BindInterface = "Ethernet adapter"
	in.ServerIP = "203.0.113.8"
	c, out := output(t, in)
	route := c["route"].(map[string]any)
	dns := c["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if route["default_interface"] != in.BindInterface || route["auto_detect_interface"] != nil ||
		dns["bind_interface"] != in.BindInterface || dns["prefer_go"] != true ||
		out["bind_interface"] != in.BindInterface {
		t.Fatal("second core can loop through TUN")
	}
	if out["server"] != in.ServerIP || out["tls"].(map[string]any)["server_name"] != "vpn.example" {
		t.Fatal("pre-resolution changed TLS identity")
	}
	in.Server.SingBox = json.RawMessage(`{"type":"hysteria2","server":"vpn.example","server_port":443,"password":"fixture","tls":{"enabled":true,"server_name":"explicit.example"}}`)
	_, out = output(t, in)
	if out["tls"].(map[string]any)["server_name"] != "explicit.example" {
		t.Fatal("explicit SNI lost")
	}
	in.ServerIP = ""
	in.Server.SingBox = json.RawMessage(`{"type":"hysteria2","server":"127.0.0.1","server_port":443,"tls":{"enabled":true}}`)
	output(t, in)
}

func TestRejectUnsafeOrInvalidInput(t *testing.T) {
	changes := []func(*Input){
		func(i *Input) { i.User = "" }, func(i *Input) { i.Pass = "" },
		func(i *Input) { i.SocksPort = 0 }, func(i *Input) { i.SocksPort = 65536 },
		func(i *Input) { i.Server.Core = model.CoreXray },
		func(i *Input) { i.Server.Unsupported = "fixture unsupported" },
		func(i *Input) { i.Server.SingBox = json.RawMessage(`{`) },
		func(i *Input) { i.Settings.Mode = "unknown" },
		func(i *Input) { i.Settings.Mode = "tun" },
		func(i *Input) { i.Settings.Mode = "tun"; i.BindInterface = "Ethernet" },
		func(i *Input) { i.ServerIP = "203.0.113.1/24" },
		func(i *Input) { i.BindInterface = "bad\nadapter" },
		func(i *Input) { i.Settings.HyUpMbps = -1 },
		func(i *Input) { i.Settings.HyDownMbps = 1000001 },
		func(i *Input) { i.Settings.Fragment = "invalid" },
	}
	for _, change := range changes {
		in := input()
		change(&in)
		if _, err := Build(in); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	for _, raw := range []string{
		`{"type":"direct","server":"vpn.example","server_port":443}`,
		`{"type":"hysteria2","server":"vpn.example","server_port":443,"tls":{"enabled":false}}`,
		`{"type":"hysteria2","server":"vpn.example","server_port":443,"tls":{"enabled":true,"certificate_path":"fixture-secret-path"}}`,
		`{"type":"hysteria2","server":"vpn.example","server_port":443,"tls":{"enabled":true,"ech":{"config_path":"fixture-secret-path"}}}`,
		`{"type":"hysteria2","server":"vpn.example","server_port":443,"detour":"fixture-secret"}`,
		`{"type":"hysteria2","server":"vpn.example","server_port":443,"bind_interface":"fixture-secret"}`,
		`{"type":"hysteria2","server":"vpn.example","server_port":443,"domain_resolver":"fixture-secret"}`,
		`{"type":"hysteria2","server":"vpn.example","server_port":65536,"tls":{"enabled":true}}`,
		`{"type":"hysteria2","server":"vpn.example","server_port":443.5,"tls":{"enabled":true}}`,
		`{"type":"hysteria2","server":"https://fixture-secret","server_port":443,"tls":{"enabled":true}}`,
		`{"type":"hysteria2","server":"vpn.example","tls":{"enabled":true}}`,
		`{"type":"shadowsocks","server":"vpn.example","server_port":443,"plugin":"fixture-secret-executable"}`,
		`{"type":"ssh","server":"vpn.example","server_port":22}`,
	} {
		in := input()
		in.Server.SingBox = json.RawMessage(raw)
		_, err := Build(in)
		if err == nil {
			t.Fatalf("unsafe config accepted: %s", raw)
		}
		if strings.Contains(err.Error(), "fixture-secret") || strings.Contains(err.Error(), "vpn.example") {
			t.Fatal("error exposed subscription input")
		}
	}
}

func TestRemoteTLSSettingsAndNotes(t *testing.T) {
	for _, kind := range []string{"vless", "vmess", "trojan"} {
		in := input()
		in.Server.SingBox = json.RawMessage(`{"type":"` + kind + `","server":"vpn.example","server_port":443,"tls":{"enabled":true,"insecure":true}}`)
		in.Settings.Fragment = "on"
		in.Settings.Fingerprint = "firefox"
		_, out := output(t, in)
		tls := out["tls"].(map[string]any)
		if tls["fragment"] != true || tls["utls"].(map[string]any)["fingerprint"] != "firefox" || tls["insecure"] != true {
			t.Fatal("remote TLS settings lost")
		}
		if notes := Notes(in.Server, in.Settings); len(notes) != 0 {
			t.Fatal("incorrect limitation", notes)
		}
	}
	in := input()
	in.Settings.Fragment, in.Settings.Fingerprint = "on", "chrome"
	if got := Notes(in.Server, in.Settings); len(got) != 2 {
		t.Fatal("missing transport limitation notes")
	}
	if got := Notes(in.Server, model.Settings{}); len(got) != 0 {
		t.Fatal("notes without settings")
	}
	if got := Notes(model.Server{}, in.Settings); len(got) != 0 {
		t.Fatal("notes for malformed outbound")
	}
}

func TestBridgeOwnsLocalOutbound(t *testing.T) {
	server := input().Server
	server.FullConfig = json.RawMessage(`{"log":{"access":"untrusted"}}`)
	got, err := Bridge(server, 20123, "bridge-user", "bridge-pass")
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != server.Address || got.Port != server.Port || got.Core != model.CoreSingbox || got.FullConfig != nil {
		t.Fatal("bridge lost endpoint or retained full provider config")
	}
	out := decode(t, got.Outbound)
	s := out["settings"].(map[string]any)
	if out["protocol"] != "socks" || s["address"] != "127.0.0.1" ||
		s["user"] != "bridge-user" || s["pass"] != "bridge-pass" {
		t.Fatal("bridge not local/authenticated")
	}
	for _, tc := range []struct {
		port       int
		user, pass string
	}{
		{0, "u", "p"}, {65536, "u", "p"}, {12, "", "p"}, {12, "u", ""},
	} {
		if _, err := Bridge(server, tc.port, tc.user, tc.pass); err == nil {
			t.Fatal("invalid bridge accepted")
		}
	}
	server.Unsupported = "reason"
	if _, err := Bridge(server, 12, "u", "p"); err == nil {
		t.Fatal("unsupported bridge accepted")
	}
}

func TestRealSingboxValidation(t *testing.T) {
	bin := os.Getenv("SINGBOX_BIN")
	if bin == "" {
		t.Skip("SINGBOX_BIN not set")
	}
	for _, fixture := range []string{
		string(input().Server.SingBox),
		`{"type":"hysteria2","server":"vpn.example","server_port":443,"password":"fixture","obfs":{"type":"gecko","password":"test-password"},"tls":{"enabled":true}}`,
		`{"type":"hysteria2","server":"vpn.example","server_ports":["443:445"],"password":"fixture","tls":{"enabled":true}}`,
		`{"type":"tuic","server":"vpn.example","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","password":"fixture","tls":{"enabled":true}}`,
		`{"type":"anytls","server":"vpn.example","server_port":443,"password":"fixture","tls":{"enabled":true}}`,
		`{"type":"shadowsocks","server":"vpn.example","server_port":443,"method":"aes-128-gcm","password":"fixture"}`,
		`{"type":"naive","server":"vpn.example","server_port":443,"username":"fixture","password":"fixture","tls":{"enabled":true}}`,
	} {
		in := input()
		in.Server.SingBox = json.RawMessage(fixture)
		b, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "check", "-c", file).CombinedOutput(); err != nil {
			t.Fatalf("real validator: %v\n%s", err, out)
		}
	}
}
