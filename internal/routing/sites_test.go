package routing

import (
	"strings"
	"testing"

	"luch/internal/model"
)

func TestUserSiteRules(t *testing.T) {
	for _, tc := range []struct{ value, key, want string }{
		{"Example.COM", "domain", "domain:example.com"},
		{"*.example.org.", "domain", "domain:example.org"},
		{".пример.рф", "domain", "domain:xn--e1afmkfd.xn--p1ai"},
		{"203.0.113.18", "ip", "203.0.113.18"},
		{"203.0.113.18/24", "ip", "203.0.113.0/24"},
		{"2001:db8::1/64", "ip", "2001:db8::/64"},
		{"::ffff:192.0.2.1", "ip", "192.0.2.1"},
	} {
		rules, err := SiteRules([]model.SiteRule{{Value: tc.value, Action: "proxy"}})
		if err != nil {
			t.Fatalf("%s: %v", tc.value, err)
		}
		rule := rules[0].(map[string]any)
		if rule[tc.key].([]string)[0] != tc.want || rule["outboundTag"] != ProxyTag {
			t.Fatal("bad normalization", rule)
		}
	}
	for _, bad := range []string{"", " ", "https://secret.example/path", "example.com:443", "secret.example/path", "regexp:.*", "*", "a..b", "-a.example", "a_.example", "999.0.0.1", "fe80::1%eth0", "203.0.113.1/33", strings.Repeat("a", 64) + ".example"} {
		if _, err := SiteRules([]model.SiteRule{{Value: bad, Action: "block"}}); err == nil {
			t.Fatalf("accepted invalid site %q", bad)
		} else if strings.Contains(err.Error(), "secret.example") {
			t.Fatal("error exposed the person's input")
		}
	}
	if _, err := SiteRules([]model.SiteRule{{Value: "example.org", Action: "invalid"}}); err == nil {
		t.Fatal("invalid action accepted")
	}
	if _, err := SiteRules(make([]model.SiteRule, 10001)); err == nil {
		t.Fatal("unbounded site rules")
	}
	rules, err := SiteRules([]model.SiteRule{{Value: "a.example", Action: "block"}, {Value: "b.example", Action: "direct"}})
	if err != nil || len(rules) != 2 || rules[0].(map[string]any)["outboundTag"] != BlockTag || rules[1].(map[string]any)["outboundTag"] != DirectTag {
		t.Fatal("order/action changed")
	}
}
