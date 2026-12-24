package app

import (
	"strings"
	"testing"

	"luch/internal/links"
	"luch/internal/model"
)

// The engine's dial-name list comes from xrayconf for Xray servers (address and an XHTTP
// download host) and stays the plain address for sing-box servers.
func TestServerHostsFollowCore(t *testing.T) {
	x, err := links.Parse("vless://" + testUUID + "@vpn.luch-lab.example:443?type=tcp&security=tls&sni=front.luch-lab.example&encryption=none#X")
	if err != nil || len(x) != 1 {
		t.Fatalf("parse: %v %d", err, len(x))
	}
	if h := serverHosts(x[0]); len(h) != 1 || h[0] != "vpn.luch-lab.example" {
		t.Fatalf("xray hosts %v", h)
	}
	sb := model.Server{Core: model.CoreSingbox, Address: "hy.luch-lab.example"}
	if h := serverHosts(sb); len(h) != 1 || h[0] != "hy.luch-lab.example" {
		t.Fatalf("sing-box hosts %v", h)
	}
	if h := serverHosts(model.Server{Core: model.CoreSingbox, Address: "203.0.113.9"}); len(h) != 0 {
		t.Fatalf("ip hosts %v", h)
	}
}

// RealDeps passes ServerIPs to xrayconf: Xray dials the IP, TLS keeps the server name.
func TestRealBuildDialsServerIP(t *testing.T) {
	x, err := links.Parse("vless://" + testUUID + "@vpn.luch-lab.example:443?type=tcp&security=tls&sni=front.luch-lab.example&encryption=none#X")
	if err != nil {
		t.Fatal(err)
	}
	d := RealDeps()
	cfg, err := d.Build(BuildInput{Server: x[0], Settings: model.Settings{}, Profile: d.BuiltInProfile(), SocksPort: 10808, HTTPPort: 10809,
		User: "u", Pass: "p", APIPort: 10810, TunName: "luch-test",
		ServerIP: "203.0.113.7", ServerIPs: map[string]string{"vpn.luch-lab.example": "203.0.113.7"}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	if !strings.Contains(s, `"203.0.113.7"`) || !strings.Contains(s, "front.luch-lab.example") {
		t.Fatalf("config lacks IP or SNI:\n%s", s)
	}
	if strings.Contains(s, `"address": "vpn.luch-lab.example"`) || strings.Contains(s, `"address":"vpn.luch-lab.example"`) {
		t.Fatalf("still dials the name:\n%s", s)
	}
}
