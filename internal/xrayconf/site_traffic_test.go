package xrayconf

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"luch/internal/model"
)

func TestLocalSiteOverrideDecisions(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "site-override-ok") }))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)
	port, local := freePort(t), freePort(t)
	hosts := map[string]any{"user-direct.test": "127.0.0.1", "user-proxy.ru": "127.0.0.1", "user-block.ru": "127.0.0.1"}
	upstream, _ := json.Marshal(map[string]any{
		"inbounds":  []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIP"}}},
		"dns":       map[string]any{"hosts": hosts, "servers": []string{"1.1.1.1"}},
	})
	stop := startTestCore(t, bin, upstream, "site-server")
	profile, _ := json.Marshal(map[string]any{
		"Name": "Conflicting provider policy", "GlobalProxy": true, "DomainStrategy": "AsIs",
		"ProxySites": []string{"user-direct.test"}, "DirectSites": []string{"ru"}, "DnsHosts": hosts,
	})
	config, err := Build(Input{
		Server:   model.Server{Outbound: json.RawMessage(`{"protocol":"socks","settings":{"address":"127.0.0.1","port":` + strconv.Itoa(port) + `}}`)},
		HTTPPort: local, Profile: model.RoutingProfile{Raw: profile},
		Settings: model.Settings{Mode: "proxy", SiteRules: []model.SiteRule{
			{Value: "user-direct.test", Action: "direct"}, {Value: "user-proxy.ru", Action: "proxy"}, {Value: "user-block.ru", Action: "block"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	startTestCore(t, bin, config, "site-client")
	proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(local))
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	get := func(host string) bool {
		response, err := client.Get("http://" + host + ":" + targetURL.Port())
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 100))
		return err == nil && string(body) == "site-override-ok"
	}
	for _, host := range []string{"user-direct.test", "user-proxy.ru"} {
		ok := false
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
			if get(host) {
				ok = true
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if !ok {
			t.Fatal("site rule not applied", host)
		}
	}
	if get("user-block.ru") {
		t.Fatal("provider direct rule overrode personal block")
	}
	stop()
	if !get("user-direct.test") {
		t.Fatal("personal direct override depended on VPN")
	}
	if get("user-proxy.ru") {
		t.Fatal("provider .ru direct rule overrode personal proxy rule")
	}
	t.Log("personal direct/proxy/block override conflicting profile; stopped-server negative control passed")
}
