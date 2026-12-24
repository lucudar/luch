package subs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"luch/internal/model"
)

// Synthetic source-shaped fixtures, not a provider subscription:
// 3x-ui service.go at 10b8dc2800e1d4260ff88a77a94007b17246a24c;
// Remnawave xray.generator.service.ts at 6853666801d6d1925b6aec55824106100485777a.
func TestPanelHysteriaSubscriptionRefresh(t *testing.T) {
	finalmask := `{"udp":[{"type":"salamander","settings":{"password":"fixture-mask"}},{"type":"udphop","settings":{"mode":"intervalRemote","interval":30,"remotePorts":"443,8443-8444"}}]}`
	base := "hysteria2://fixture-auth@example.test:443?sni=example.test"
	for _, tc := range []struct {
		name, body, protocol string
		encoded              bool
	}{
		{"3x-ui-security", base + "&security=tls", "hysteria2", false},
		{"3x-ui-fingerprint", base + "&fp=chrome", "hysteria2", false},
		{"remnawave-finalmask", base + "&fm=" + url.QueryEscape(finalmask), "hysteria2", true},
		{"combined", base + "&security=tls&fp=chrome&obfs=salamander&obfs-password=fixture-mask&mport=443,8443-8444&hopInterval=30&fm=" + url.QueryEscape(finalmask), "hysteria2", true},
		{"3x-ui-hy1", "hysteria://fixture-auth@example.test:443?security=tls&fp=chrome&sni=example.test", "hysteria", true},
		{"metadata", base + "&group=fixture-group", "hysteria2", false},
		{"native-xray-json", `[{"remarks":"Synthetic HY2","outbounds":[{"tag":"proxy","protocol":"hysteria","settings":{"address":"example.test","port":443,"version":2},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.test"},"hysteriaSettings":{"version":2,"auth":"fixture-auth"}}}]}]`, "hysteria2", false},
		{"singbox-json", `{"outbounds":[{"type":"hysteria2","server":"example.test","server_port":443,"password":"fixture-auth","tls":{"enabled":true,"server_name":"example.test"},"obfs":{"type":"salamander","password":"fixture-mask"}}]}`, "hysteria2", false},
		{"clash-yaml", "proxies:\n  - name: Synthetic HY2\n    type: hysteria2\n    server: example.test\n    port: 443\n    password: fixture-auth\n    sni: example.test\n    obfs: salamander\n    obfs-password: fixture-mask\n", "hysteria2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			if tc.encoded {
				body = base64.StdEncoding.EncodeToString([]byte(body))
			}
			var hits int
			s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
				hits++
				if r.Header.Get("X-Hwid") != "same-device" {
					t.Error("missing existing device identity")
				}
				w.Header().Set("Profile-Title", "Synthetic")
				fmt.Fprint(w, body)
			})
			sub, servers, _, err := Fetch(context.Background(), model.Subscription{ID: "old-sub", URL: s.URL, UserAgent: "Luch/0.3.1"}, "same-device")
			if err != nil || len(servers) != 1 {
				t.Fatalf("refresh: servers=%d err=%v", len(servers), err)
			}
			server := servers[0]
			if server.Protocol != tc.protocol || server.Unsupported != "" {
				t.Fatalf("source-shaped server rejected: protocol=%s reason=%s", server.Protocol, server.Unsupported)
			}
			if hits != 1 || sub.ID != "old-sub" || server.SubID != "old-sub" || len(sub.ServerIDs) != 1 || sub.ServerIDs[0] != server.ID {
				t.Fatal("refresh changed identity scope or made extra requests")
			}
			// A metadata fix must not switch off TLS verification.
			raw, _ := json.Marshal(server)
			if strings.Contains(string(raw), `"insecure":true`) || strings.Contains(string(raw), `"allowInsecure":true`) || server.Security == "tls-insecure" {
				t.Fatal("refresh silently disabled certificate verification")
			}
			log := Summary(servers)
			if strings.Contains(log, "fixture-") || strings.Contains(log, "example.test") {
				t.Fatal("provider data leaked into refresh summary")
			}
		})
	}
}
