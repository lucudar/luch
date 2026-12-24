package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"

	"luch/internal/model"
	"luch/internal/routing"
)

func TestSiteRulesBeforeApplicationAndProfile(t *testing.T) {
	in := testInput()
	in.Settings.Mode = "tun"
	in.Server.Address = "vpn.example"
	in.ServerIP = "203.0.113.7"
	in.Settings.AppRules = []model.AppRule{{Process: "browser.exe", Action: "direct"}}
	in.Settings.SiteRules = []model.SiteRule{{Value: "ru", Action: "proxy"}, {Value: "example.org", Action: "block"}, {Value: "192.0.2.1", Action: "direct"}}
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(b, &config); err != nil {
		t.Fatal(err)
	}
	rules := config["routing"].(map[string]any)["rules"].([]any)
	endpoint := rules[0].(map[string]any)
	if endpoint["domain"].([]any)[0] != "full:vpn.example" || endpoint["outboundTag"] != routing.DirectTag {
		t.Fatal("endpoint is not exempt before all traffic rules")
	}
	if rules[1].(map[string]any)["outboundTag"] != "luch-dns-out" {
		t.Fatal("lost DNS interception priority")
	}
	if rules[2].(map[string]any)["domain"].([]any)[0] != "domain:ru" ||
		rules[2].(map[string]any)["outboundTag"] != routing.ProxyTag ||
		rules[3].(map[string]any)["outboundTag"] != routing.BlockTag ||
		rules[4].(map[string]any)["outboundTag"] != routing.DirectTag ||
		rules[5].(map[string]any)["process"].([]any)[0] != "browser.exe" {
		t.Fatal("user site rules lost priority")
	}
	for _, raw := range rules {
		ips, _ := raw.(map[string]any)["ip"].([]any)
		for _, ip := range ips {
			if ip == in.ServerIP {
				t.Fatal("domain resolution granted unrelated shared-IP traffic a direct exception")
			}
		}
	}
}

func TestTunDNSPeerAndSecondCoreWFP(t *testing.T) {
	in := testInput()
	in.Settings.Mode = "tun"
	in.Settings.KillSwitch = true
	in.Settings.Fragment = "on"
	in.Server.Core = model.CoreSingbox
	in.Server.Address = "203.0.113.8"
	in.Server.Outbound = json.RawMessage(`{"protocol":"socks","settings":{"address":"127.0.0.1","port":30000,"user":"u","pass":"p"}}`)
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"all"`) || strings.Contains(string(b), `"dialerProxy"`) || strings.Contains(string(b), "autoSystemDnsToGateway") {
		t.Fatal("second core blocked by Xray WFP or plaintext bridge fragmented")
	}
	if !strings.Contains(string(b), "172.19.0.2") || !strings.Contains(string(b), "fdfe:dcba:9876::2") {
		t.Fatal("DNS peer must not be the adapter's own address")
	}
}

func TestUserSiteValidationAndEndpoint(t *testing.T) {
	for _, mutate := range []func(*Input){
		func(i *Input) { i.Settings.SiteRules = []model.SiteRule{{Value: "example.org", Action: "bad"}} },
		func(i *Input) { i.Settings.HyUpMbps = -1 },
		func(i *Input) { i.Settings.Mode = "tun"; i.ServerIP = "secret.invalid" },
		func(i *Input) { i.Settings.Mode = "tun"; i.Server.Address = "secret.invalid/path" },
	} {
		in := testInput()
		mutate(&in)
		if _, err := Build(in); err == nil {
			t.Fatal("accepted invalid settings")
		} else if strings.Contains(err.Error(), "secret.invalid") {
			t.Fatal("endpoint exposed in error")
		}
	}
	in := testInput()
	in.Settings.Mode = "tun"
	in.Server.Address = "2001:db8::8"
	if _, err := Build(in); err != nil {
		t.Fatal(err)
	}
}

func TestHysteriaBandwidthSettings(t *testing.T) {
	in := testInput()
	in.Server.Outbound = json.RawMessage(`{"protocol":"hysteria","settings":{"version":2,"address":"127.0.0.1","port":443},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"localhost"},"hysteriaSettings":{"version":2,"auth":"fixture"}}}`)
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"congestion": "bbr"`) || strings.Contains(string(b), "brutalUp") {
		t.Fatal("HY2 defaults must not request Brutal")
	}
	in.Settings.HyUpMbps, in.Settings.HyDownMbps = 7, 11
	b, err = Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"congestion": "brutal"`, `"brutalUp": "7mbps"`, `"brutalDown": "11mbps"`} {
		if !strings.Contains(string(b), want) {
			t.Fatal("bandwidth setting absent", want)
		}
	}
}
