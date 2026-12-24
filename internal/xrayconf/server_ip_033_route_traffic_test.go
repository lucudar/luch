package xrayconf

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
)

// Exercise the exact Build(TUN) routing table with an ordinary local HTTP
// inbound, omitting only the privileged/platform-specific TUN listener. This
// is real Xray routing proof, not a Windows adapter/loop-prevention test.
func TestLocalServerIP033SharedAddressPolicy(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for shared endpoint-IP routing proof")
	}
	for _, binding := range []string{"primary", "detour"} {
		for _, action := range []string{"profile-proxy", "proxy", "block", "direct"} {
			t.Run(binding+"/"+action, func(t *testing.T) {
				payload := bytes.Repeat([]byte("ownroute"), 69632) // 557056 B
				var targetRequests atomic.Int64
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					targetRequests.Add(1)
					_, _ = w.Write(payload)
				}))
				defer target.Close()

				port := freePort(t)
				remote, _ := json.Marshal(map[string]any{
					"inbounds": []any{map[string]any{
						"listen": "0.0.0.0", "port": port, "protocol": "socks",
						"settings": map[string]any{"auth": "noauth"},
					}},
					"outbounds": []any{map[string]any{
						"protocol": "freedom", "settings": map[string]any{
							"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
						},
					}},
				})
				stopRemote := startTestCore(t, bin, remote, "own-shared-ip-server")
				primary := map[string]any{
					"tag": "own-primary", "protocol": "socks",
					"settings": map[string]any{"address": "vpn.example.test", "port": port},
				}
				in := Input{
					Server: model.Server{
						Core: model.CoreXray, Protocol: "socks", Address: "vpn.example.test", Port: port,
					},
					ServerIP: "127.0.0.1", HTTPPort: freePort(t),
					Settings: model.Settings{Mode: "tun"},
				}
				if binding == "detour" {
					// Only the secondary endpoint shares the target's IP.
					// Both SOCKS peers are our same real Xray process.
					in.ServerIP = "127.0.0.2"
					in.ServerIPs = map[string]string{"download.example.test": "127.0.0.1"}
					primary["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": "own-detour"}}
					in.Server.FullConfig, _ = json.Marshal(map[string]any{"outbounds": []any{
						primary, map[string]any{
							"tag": "own-detour", "protocol": "socks",
							"settings": map[string]any{"address": "download.example.test", "port": port},
						},
					}})
				} else {
					in.Server.Outbound, _ = json.Marshal(primary)
				}
				// Explicit personal policy wins against a conflicting profile.
				profileProxy := action == "profile-proxy" || action == "direct"
				profile := map[string]any{
					"Name": "Own shared-IP policy", "GlobalProxy": profileProxy, "DomainStrategy": "AsIs",
				}
				if profileProxy {
					profile["ProxyIp"] = []string{"127.0.0.1"}
				} else {
					profile["DirectIp"] = []string{"127.0.0.1"}
				}
				in.Profile.Raw, _ = json.Marshal(profile)
				if action != "profile-proxy" {
					in.Settings.SiteRules = []model.SiteRule{{Value: "127.0.0.1", Action: action}}
				}
				config, err := Build(in)
				if err != nil {
					t.Fatal(err)
				}
				var doc map[string]any
				if json.Unmarshal(config, &doc) != nil {
					t.Fatal("invalid generated JSON")
				}
				var inbounds []any
				for _, raw := range doc["inbounds"].([]any) {
					if raw.(map[string]any)["protocol"] != "tun" {
						inbounds = append(inbounds, raw)
					}
				}
				doc["inbounds"] = inbounds
				config, _ = json.Marshal(doc)
				startTestCore(t, bin, config, "own-shared-ip-client")
				proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(in.HTTPPort))
				tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
				defer tr.CloseIdleConnections()
				client := &http.Client{Transport: tr, Timeout: time.Second}
				request := func() bool {
					response, err := client.Get(target.URL)
					if err != nil {
						return false
					}
					defer response.Body.Close()
					body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(payload)+1)))
					return err == nil && bytes.Equal(body, payload)
				}
				// Wait only for the local listener, not for a target request:
				// blocked policy must not touch the target even during startup.
				ip033Wait(t, in.HTTPPort)
				if action == "block" {
					for range 3 {
						if request() {
							t.Fatal("endpoint-IP exception bypassed personal block")
						}
					}
					if targetRequests.Load() != 0 {
						t.Fatal("blocked request reached target")
					}
					t.Log("personal block: 3 refusals, target_requests=0")
					return
				}
				if !request() {
					t.Fatal("initial own-server transfer failed")
				}
				before := targetRequests.Load()
				stopRemote()
				if action == "direct" {
					if !request() || targetRequests.Load() != before+1 {
						t.Fatal("personal direct rule depended on proxy")
					}
					t.Logf("personal direct survives stopped proxy: %d B", len(payload))
					return
				}
				for range 3 {
					if request() {
						t.Fatal("shared endpoint-IP traffic bypassed proxy after remote stopped")
					}
				}
				if targetRequests.Load() != before {
					t.Fatal("stopped proxy still reached target directly")
				}
				t.Logf("profile/personal proxy: %d B, stopped-remote 3 refusals, no new target requests", len(payload))
			})
		}
	}
}
