package subs

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"luch/internal/brand"
	"luch/internal/model"
)

func TestExplicitClientUserAgents(t *testing.T) {
	for _, tc := range []struct{ ua, client string }{
		{"", "luch"}, {brand.UserAgent(), "luch"}, {"Luch/0.3.1", "luch"},
		{"Happ/1.63.1 (compatible; Luch/0.3.2)", "happ"}, {"ProviderCustom/7", "custom"},
		{"Some-Luch/1", "custom"}, {"happ/1.63.1", "custom"},
	} {
		if got := ClientForUserAgent(tc.ua); got != tc.client {
			t.Fatalf("%q: %q, want %q", tc.ua, got, tc.client)
		}
	}
	for _, client := range []string{"luch", "happ"} {
		ua, err := UserAgentForClient(client)
		if err != nil || ClientForUserAgent(ua) != client {
			t.Fatalf("%s: %q %v", client, ua, err)
		}
		if !strings.Contains(ua, brand.UserAgent()) {
			t.Fatal("compatibility UA must also identify Luch")
		}
	}
	for _, client := range []string{"", "custom", "http://private/token", "happ\r\nX-Evil: yes"} {
		if ua, err := UserAgentForClient(client); err == nil || ua != "" || strings.Contains(err.Error(), client) && client != "" {
			t.Fatalf("accepted or echoed invalid client")
		}
	}
}

func TestOneRequestPerExplicitClientAndUnchangedHWID(t *testing.T) {
	happ, _ := UserAgentForClient("happ")
	var hits int
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("X-Hwid") != "same-device" {
			t.Error("client selection changed HWID")
		}
		if r.UserAgent() == happ {
			if got := r.Header.Get("Accept"); !strings.Contains(got, "application/json") || strings.Contains(got, "text/html") {
				t.Errorf("bad compatibility Accept: %q", got)
			}
			fmt.Fprint(w, `{"type":"hysteria2","server":"example.test","server_port":443,"password":"synthetic","tls":{"enabled":true,"server_name":"example.test"}}`)
			return
		}
		fmt.Fprint(w, node)
	})
	for _, ua := range []string{brand.UserAgent(), happ, "ProviderCustom/7"} {
		before := hits
		sub, servers, _, err := Fetch(context.Background(), model.Subscription{ID: "same", URL: s.URL, UserAgent: ua}, "same-device")
		if err != nil || len(servers) != 1 || hits-before != 1 {
			t.Fatalf("ua=%s hits=%d servers=%d err=%v", ua, hits-before, len(servers), err)
		}
		if sub.UserAgent != ua {
			t.Fatal("refresh silently rewrote persisted UA")
		}
		want := "vless"
		if ua == happ {
			want = "hysteria2"
		}
		if servers[0].Protocol != want {
			t.Fatalf("unexpected merge or format: %s", servers[0].Protocol)
		}
	}
}
