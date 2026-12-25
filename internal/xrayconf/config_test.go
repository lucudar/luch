package xrayconf

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/model"
	"luch/internal/routing"
)

func testInput() Input {
	return Input{
		Server:   model.Server{Outbound: json.RawMessage(`{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":4443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]}}`)},
		Settings: model.Settings{Mode: "proxy"}, SocksPort: 10810, HTTPPort: 10811, APIPort: 10812,
		Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Local test","DirectSites":["domain:ru"],"DomainStrategy":"AsIs"}`)},
	}
}

func TestBuildLocalAndAuth(t *testing.T) {
	in := testInput()
	in.User = "local"
	in.Pass = "not-a-real-password"
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	for _, raw := range c["inbounds"].([]any) {
		m := raw.(map[string]any)
		if m["listen"] != "127.0.0.1" {
			t.Fatal("listener exposed", m)
		}
		if _, ok := m["settings"].(map[string]any)["accounts"]; !ok {
			t.Fatal("missing auth")
		}
	}
	if strings.Contains(string(b), `"access": ""`) {
		t.Fatal("access log enabled")
	}
}

func TestValidation(t *testing.T) {
	for _, change := range []func(*Input){
		func(i *Input) { i.Server.Unsupported = "unsupported" },
		func(i *Input) { i.SocksPort = -1 },
		func(i *Input) { i.HTTPPort = i.SocksPort },
		func(i *Input) { i.Settings.Mode = "bad" },
		func(i *Input) { i.User = "a" },
		func(i *Input) { i.Server.Outbound = json.RawMessage(`{`) },
		func(i *Input) { i.Settings.AppRules = []model.AppRule{{Process: "a.exe", Action: "block"}} },
		func(i *Input) { i.Profile = routing.BuiltIn(); i.GeoDir = t.TempDir() },
	} {
		i := testInput()
		change(&i)
		if _, err := Build(i); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
}

func TestFullConfigPolicyOwnership(t *testing.T) {
	in := testInput()
	in.Server.Outbound = json.RawMessage(`{"tag":"provider-proxy","protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","port":443,"password":"test"}]},"streamSettings":{"sockopt":{"dialerProxy":"detour"}}}`)
	in.Server.FullConfig = json.RawMessage(`{"inbounds":[{"listen":"0.0.0.0","port":6666}],"routing":{"rules":[]},"log":{"access":"/tmp/evil"},"outbounds":[{"tag":"provider-proxy","protocol":"trojan"},{"tag":"detour","protocol":"freedom"}]}`)
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"listen": "0.0.0.0"`, "6666", "/tmp/evil"} {
		if strings.Contains(string(b), s) {
			t.Fatal("provider overrides local config", s)
		}
	}
	if !strings.Contains(string(b), `"dialerProxy": "detour"`) {
		t.Fatal("lost chain")
	}
}

func TestTunConfig(t *testing.T) {
	in := testInput()
	in.Settings.Mode = "tun"
	in.Settings.KillSwitch = true
	in.Settings.AppRules = []model.AppRule{{Process: "browser.exe", Action: "proxy"}}
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"protocol": "tun"`, `"::/0"`, `"autoSystemWfpBlockLeak"`, `"misconfigtun"`, `"process"`, `"luch-dns-out"`} {
		if !strings.Contains(string(b), s) {
			t.Fatal("missing", s)
		}
	}
	// The kill switch is our own guard; Xray only keeps DNS inside the TUN.
	if strings.Contains(string(b), `"all"`) {
		t.Fatal(`kill switch must not ask Xray for "all"`)
	}
}

func TestNoGeoFirstStart(t *testing.T) {
	in := testInput()
	in.Profile = routing.BuiltIn()
	in.GeoDir = ""
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"geoip:", "geosite:", "ext:"} {
		if strings.Contains(string(b), s) {
			t.Fatal("geodata needed for first start", s)
		}
	}
	for _, s := range []string{"10.0.0.0/8", "fc00::/7", "domain:ru"} {
		if !strings.Contains(string(b), s) {
			t.Fatal("missing fallback", s)
		}
	}
}

func TestLegacyNormalizationAndChains(t *testing.T) {
	for _, fixture := range []struct{ proto, settings string }{
		{"vless", `{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]}`},
		{"vmess", `{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","security":"auto","alterId":0}]}]}`},
		{"trojan", `{"servers":[{"address":"127.0.0.1","port":443,"password":"local"}]}`},
		{"shadowsocks", `{"servers":[{"address":"127.0.0.1","port":443,"method":"aes-128-gcm","password":"local"}]}`},
		{"socks", `{"servers":[{"address":"127.0.0.1","port":443,"users":[{"user":"local","pass":"local"}]}]}`},
		{"http", `{"servers":[{"address":"127.0.0.1","port":443,"users":[{"user":"local","pass":"local"}]}]}`},
	} {
		t.Run(fixture.proto, func(t *testing.T) {
			in := testInput()
			in.Server.Outbound = json.RawMessage(`{"protocol":"` + fixture.proto + `","settings":` + fixture.settings + `}`)
			b, err := Build(in)
			if err != nil {
				t.Fatal(err)
			}
			var config map[string]any
			if json.Unmarshal(b, &config) != nil {
				t.Fatal("invalid config")
			}
			settings := config["outbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)
			if settings["vnext"] != nil || settings["servers"] != nil || settings["address"] != "127.0.0.1" {
				t.Fatal("legacy schema not normalized")
			}
			if bin := os.Getenv("XRAY_BIN"); bin != "" {
				path := filepath.Join(t.TempDir(), "legacy.json")
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
				out, err := exec.Command(bin, "run", "-test", "-config", path).CombinedOutput()
				if err != nil {
					t.Fatalf("%v: %s", err, out)
				}
			}
		})
	}
	for _, raw := range []string{
		`{"protocol":"vless","settings":{"vnext":[]}}`,
		`{"protocol":"vmess","settings":{"vnext":[{"users":[{"alterId":64}]}]}}`,
		`{"tag":"self","protocol":"socks","settings":{"address":"127.0.0.1","port":443},"streamSettings":{"sockopt":{"dialerProxy":"self"}}}`,
		`{"protocol":"socks","settings":{"address":"127.0.0.1","port":443},"proxySettings":{"tag":"absent"}}`,
	} {
		in := testInput()
		in.Server.Outbound = json.RawMessage(raw)
		if _, err := Build(in); err == nil {
			t.Fatal("invalid/cyclic chain accepted")
		}
	}
	in := testInput()
	in.Server.Outbound = nil
	in.Server.FullConfig = json.RawMessage(`{"outbounds":[{"tag":"a","protocol":"socks","settings":{"address":"127.0.0.1","port":443},"streamSettings":{"sockopt":{"dialerProxy":"b"}}},{"tag":"b","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"a"}}}]}`)
	if _, err := Build(in); err == nil {
		t.Fatal("two-element cycle accepted")
	}
}

func TestFragmentAndFingerprint(t *testing.T) {
	in := testInput()
	in.Settings.Fragment = "on"
	in.Settings.Fingerprint = "firefox"
	in.Server.Outbound = json.RawMessage(`{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"localhost"}}}`)
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"dialerProxy": "luch-fragment"`, `"fingerprint": "firefox"`} {
		if !strings.Contains(string(b), want) {
			t.Fatal("missing", want)
		}
	}
	if bin := os.Getenv("XRAY_BIN"); bin != "" {
		path := filepath.Join(t.TempDir(), "fragment.json")
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin, "run", "-test", "-config", path).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	in.Server.Outbound = json.RawMessage(`{"protocol":"hysteria","settings":{"version":2,"address":"127.0.0.1","port":443},"streamSettings":{"network":"hysteria"}}`)
	if _, err := Build(in); err == nil {
		t.Fatal("TCP fragment on UDP")
	}
}

// Set XRAY_BIN to run the real validator rather than treating JSON syntax as
// proof. The separate traffic test exercises locally generated test servers.
func TestXrayValidation(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	for _, mode := range []string{"proxy", "tun", "first-start-no-geo", "geo-policy"} {
		in := testInput()
		switch mode {
		case "proxy", "tun":
			in.Settings.Mode = mode
		case "first-start-no-geo":
			in.Profile = routing.BuiltIn()
		case "geo-policy":
			in.Profile = routing.BuiltIn()
			in.GeoDir = os.Getenv("XRAY_GEODIR")
			if in.GeoDir == "" {
				continue
			}
		}
		b, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "run", "-test", "-config", path)
		if in.GeoDir != "" {
			cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+in.GeoDir)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s validator: %v %s", mode, err, out)
		}
	}
}
