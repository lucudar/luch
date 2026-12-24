package xrayconf

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"luch/internal/model"
)

// The same local web server is reached as .ru (direct), a proxy-only name,
// and a blocked name. Removing the VPN leaves only the direct route alive.
// Both cores have explicit DNS hosts, so no external DNS/site is involved.
func TestLocalRoutingDecisions(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "routing-ok") }))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)
	proxyPort := freePort(t)
	hosts := map[string]any{"local-direct.ru": "127.0.0.1", "local-vpn.test": "127.0.0.1", "local-block.test": "127.0.0.1"}
	upstream, _ := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{map[string]any{"listen": "127.0.0.1", "port": proxyPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIP"}}},
		"dns":       map[string]any{"hosts": hosts, "servers": []string{"1.1.1.1"}},
	})
	stopVPN := startTestCore(t, bin, upstream, "routing-server")
	httpPort := freePort(t)
	rawProfile, _ := json.Marshal(map[string]any{
		"Name": "Local routing test", "GlobalProxy": "true", "DomainStrategy": "AsIs",
		"DirectSites": []string{"full:local-direct.ru"},
		"ProxySites":  []string{"full:local-vpn.test"},
		"BlockSites":  []string{"full:local-block.test"}, "DnsHosts": hosts,
	})
	config, err := Build(Input{
		Server:   model.Server{Outbound: json.RawMessage(`{"protocol":"socks","settings":{"address":"127.0.0.1","port":` + strconv.Itoa(proxyPort) + `}}`)},
		Settings: model.Settings{Mode: "proxy"}, HTTPPort: httpPort,
		Profile: model.RoutingProfile{Raw: rawProfile},
	})
	if err != nil {
		t.Fatal(err)
	}
	startTestCore(t, bin, config, "routing-client")
	proxyURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(httpPort))
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	get := func(host string) bool {
		response, err := client.Get("http://" + host + ":" + targetURL.Port())
		if err != nil {
			return false
		}
		defer response.Body.Close()
		b, err := io.ReadAll(io.LimitReader(response.Body, 100))
		return err == nil && response.StatusCode == http.StatusOK && strings.TrimSpace(string(b)) == "routing-ok"
	}
	for _, host := range []string{"local-direct.ru", "local-vpn.test"} {
		ok := false
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
			if get(host) {
				ok = true
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if !ok {
			t.Fatalf("%s did not connect", host)
		}
	}
	if get("local-block.test") {
		t.Fatal("block rule did not block")
	}
	stopVPN()
	if !get("local-direct.ru") {
		t.Fatal("Russian-name direct route depended on VPN")
	}
	if get("local-vpn.test") {
		t.Fatal("proxy-only route leaked direct after VPN stopped")
	}
	t.Log("direct .ru survives VPN stop; proxy stops; block never connects")
}
