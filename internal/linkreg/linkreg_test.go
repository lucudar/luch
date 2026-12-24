package linkreg

import (
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	for _, tt := range []struct{ link, kind, host string }{
		{"https://example.com/private/token", "subscription", "example.com"},
		{"https://example.com:8443/token", "subscription", "example.com"},
		{"happ://add/https://example.com/token#fragment", "subscription", "example.com"},
		{"incy://import/https%3A%2F%2Fexample.com%2Ftoken", "subscription", "example.com"},
		{"luch://add/https://example.com/token", "subscription", "example.com"},
		{"incy://add/vless://id@localhost:443", "server", ""},
		{"happ://crypt/opaque", "subscription", ""},
		{"incy://crypt1/opaque", "subscription", ""},
		{"happ://routing/onadd/base64data", "profile", ""},
		{"happ://autorouting/onadd/https://example.com/routing", "profile", ""},
		{"incy://routing/off", "profile", ""},
	} {
		k, h, e := Classify(tt.link)
		if e != nil || k != tt.kind || h != tt.host {
			t.Fatalf("%s: %s %s %v", tt.link, k, h, e)
		}
	}
	for _, scheme := range []string{"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "hysteria", "tuic", "anytls"} {
		k, h, e := Classify(scheme + "://opaque")
		if e != nil || k != "server" || h != "" {
			t.Fatal(scheme, k, h, e)
		}
	}
	for _, s := range []string{"http://example.com", "file:///tmp/x", "happ://connect", "happ://add/", "happ://add/happ://add/https://example.com", "https:///missing", "https://user:pass@example.com", strings.Repeat("a", 65537), "https://example.com/\nsecret", "happ://autorouting/nope/x"} {
		if _, _, e := Classify(s); e == nil {
			t.Fatal("accepted", s[:min(len(s), 30)])
		}
	}
}
func TestFromArgs(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"Luch.exe", "--open", "https://example.com/token"}, "https://example.com/token"},
		{[]string{"Luch.exe", "--open=https://example.com/token"}, "https://example.com/token"},
		{[]string{"Luch.exe", "vless://opaque"}, "vless://opaque"},
		{[]string{"Luch.exe", "--open"}, ""},
		{[]string{"Luch.exe", "--open", "bad", "https://example.com"}, ""},
	} {
		s, ok := FromArgs(tt.args)
		if s != tt.want || ok != (tt.want != "") {
			t.Fatal(s, ok)
		}
	}
}
