package routing

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"luch/internal/model"
)

func TestBuiltInPolicy(t *testing.T) {
	result, err := Compile(BuiltIn())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(result)
	for _, s := range []string{"geosite:category-ru", "geoip:direct", "luch-proxy", "luch-direct", "https://1.1.1.1/dns-query"} {
		if !strings.Contains(string(b), s) {
			t.Errorf("missing %s", s)
		}
	}
	rules := result.Routing["rules"].([]any)
	if rules[len(rules)-1].(map[string]any)["outboundTag"] != ProxyTag {
		t.Fatal("unsafe default")
	}
}

func TestImportAndOrder(t *testing.T) {
	raw := `{"Name":"Тест","RouteOrder":"direct-block-proxy","GlobalProxy":false,"DirectSites":["example.ru"],"ProxySites":["full:blocked.ru"],"BlockIp":["192.0.2.1"]}`
	p, err := Parse("incy://routing/onadd/" + base64.StdEncoding.EncodeToString([]byte(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Тест" {
		t.Fatal(p.Name)
	}
	r, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	rules := r.Routing["rules"].([]any)
	if rules[2].(map[string]any)["outboundTag"] != DirectTag {
		t.Fatal(rules)
	}
	if rules[len(rules)-1].(map[string]any)["outboundTag"] != DirectTag {
		t.Fatal(rules)
	}
}

func TestRemoteAndInvalid(t *testing.T) {
	p, err := Parse("happ://autorouting/onadd/https://example.com/profile.json")
	if err != nil || p.SourceURL != "https://example.com/profile.json" {
		t.Fatal(p, err)
	}
	if _, err = Compile(p); err == nil {
		t.Fatal("unfetched profile silently replaced")
	}
	for _, raw := range []string{`{}`, `{"Name":"a","DirectIp":"not-list"}`, `{"Name":"a","RouteOrder":"proxy-proxy-proxy"}`, `{"Name":"a","Geoipurl":"http://x/x"}`, `{"Name":"a","RemoteDNSType":"unknown"}`, `{"Name":"a","DomainStrategy":"bad"}`} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	_, err = Compile(model.RoutingProfile{Raw: json.RawMessage(`{"DirectIp":["geoip:ru"],"FakeDNS":"true"}`)})
	if err != nil {
		t.Fatal(err)
	}
}
