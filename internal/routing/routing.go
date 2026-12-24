// Package routing translates the documented Happ/INCY profile into Xray policy.
// It never downloads files or changes system routes.
package routing

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"

	"luch/internal/model"
)

const DirectTag = "luch-direct"
const ProxyTag = "luch-proxy"
const BlockTag = "luch-block"
const DNSTag = "luch-dns"

type Result struct {
	Routing    map[string]any
	DNS        map[string]any
	GeoIPURL   string
	GeoSiteURL string
	FakeDNS    bool
}

// BuiltIn routes Russian domains and the roscomvpn DIRECT IP list directly;
// everything else uses the selected VPN. DIRECT is not a guarantee covering
// every geographically Russian IP. Full policy requires both geodata files.
func BuiltIn() model.RoutingProfile {
	raw := json.RawMessage(`{
		"Name":"РФ напрямую, остальное через VPN","GlobalProxy":"true",
		"DomainStrategy":"IPIfNonMatch","RouteOrder":"block-proxy-direct",
		"DirectSites":["geosite:category-ru","domain:ru","domain:su","domain:xn--p1ai"],
		"DirectIp":["geoip:private","geoip:direct"],
		"RemoteDNSType":"DoH","RemoteDNSDomain":"https://1.1.1.1/dns-query","RemoteDNSIP":"1.1.1.1",
		"DomesticDNSType":"DoH","DomesticDNSDomain":"https://common.dot.dns.yandex.net/dns-query","DomesticDNSIP":"77.88.8.8",
		"Geoipurl":"https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geoip/release/geoip.dat",
		"Geositeurl":"https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geosite/release/geosite.dat",
		"FakeDNS":"false"
	}`)
	return model.RoutingProfile{ID: "ru-direct", Name: "РФ напрямую, остальное через VPN", Raw: raw, BuiltIn: true}
}

// Parse accepts inline JSON, base64 JSON, and open happ/incy routing deeplinks.
// Remote URLs are returned as SourceURL; fetching is the caller's responsibility.
func Parse(text string) (model.RoutingProfile, error) {
	s := strings.TrimSpace(text)
	if len(s) > 2<<20 {
		return model.RoutingProfile{}, errors.New("профиль маршрутизации слишком большой")
	}
	auto := false
	for _, scheme := range []string{"happ://", "incy://", "://"} {
		if strings.HasPrefix(strings.ToLower(s), scheme) {
			rest := s[len(scheme):]
			kind, tail, ok := strings.Cut(rest, "/")
			if !ok || (kind != "routing" && kind != "autorouting") {
				return model.RoutingProfile{}, errors.New("неподдерживаемая ссылка профиля маршрутизации")
			}
			auto = kind == "autorouting"
			s = tail
			for _, prefix := range []string{"onadd/", "add/"} {
				s = strings.TrimPrefix(s, prefix)
			}
			if decoded, err := url.PathUnescape(s); err == nil {
				s = decoded
			}
			break
		}
	}
	if u, err := url.Parse(s); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
		if u.User != nil {
			return model.RoutingProfile{}, errors.New("URL профиля с учётными данными не поддерживается")
		}
		// SourceURL also carries a one-off remote import until it has been fetched.
		// The caller decides whether to keep it for periodic updates.
		_ = auto
		return model.RoutingProfile{ID: profileID([]byte(s)), Name: "Удалённый профиль", SourceURL: s}, nil
	}
	if !strings.HasPrefix(s, "{") {
		s = strings.TrimPrefix(s, "base64:")
		var decoded []byte
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(s); err == nil {
				decoded = b
				break
			}
		}
		if decoded == nil {
			return model.RoutingProfile{}, errors.New("профиль должен содержать JSON или открытый base64 JSON")
		}
		s = string(decoded)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(s), &fields) != nil || fields == nil {
		return model.RoutingProfile{}, errors.New("некорректный JSON профиля маршрутизации")
	}
	known := false
	for k := range fields {
		switch strings.ToLower(k) {
		case "name", "directsites", "directip", "proxysites", "proxyip", "blocksites", "blockip", "globalproxy", "domainstrategy":
			known = true
		}
	}
	if !known {
		return model.RoutingProfile{}, errors.New("JSON не является профилем Happ/INCY")
	}
	var name string
	for k, v := range fields {
		if strings.EqualFold(k, "Name") {
			_ = json.Unmarshal(v, &name)
		}
	}
	if name == "" {
		name = "Импортированный профиль"
	}
	p := model.RoutingProfile{ID: profileID([]byte(s)), Name: name, Raw: json.RawMessage(s)}
	if _, err := Compile(p); err != nil {
		return model.RoutingProfile{}, err
	}
	return p, nil
}

func profileID(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Compile returns policy with a terminal catch-all, never implicit direct access.
// Imported route ordering and GlobalProxy are honoured. Explicit per-app rules
// are added separately by xrayconf before the profile's rules.
func Compile(profile model.RoutingProfile) (Result, error) {
	if len(profile.Raw) == 0 {
		if profile.SourceURL != "" {
			return Result{}, errors.New("сначала загрузите удалённый профиль маршрутизации")
		}
		profile = BuiltIn()
	}
	var original map[string]json.RawMessage
	if json.Unmarshal(profile.Raw, &original) != nil || original == nil {
		return Result{}, errors.New("некорректный JSON профиля маршрутизации")
	}
	f := make(map[string]json.RawMessage, len(original))
	for k, v := range original {
		f[strings.ToLower(k)] = v
	}
	var fieldErr bool
	str := func(key, fallback string) string {
		v := f[strings.ToLower(key)]
		if len(v) == 0 {
			return fallback
		}
		var s string
		if json.Unmarshal(v, &s) == nil {
			return s
		}
		var b bool
		if json.Unmarshal(v, &b) == nil {
			if b {
				return "true"
			}
			return "false"
		}
		fieldErr = true
		return fallback
	}
	list := func(key string) []string {
		v := f[strings.ToLower(key)]
		if len(v) == 0 {
			return nil
		}
		var values []string
		if json.Unmarshal(v, &values) != nil {
			fieldErr = true
		}
		for i := range values {
			values[i] = strings.TrimSpace(values[i])
			if values[i] == "" {
				fieldErr = true
			}
		}
		return values
	}
	strategy := str("DomainStrategy", "IPIfNonMatch")
	switch strategy {
	case "AsIs", "IPIfNonMatch", "IPOnDemand":
	default:
		return Result{}, errors.New("неподдерживаемая DomainStrategy профиля")
	}
	order := strings.Split(str("RouteOrder", "block-proxy-direct"), "-")
	if len(order) != 3 {
		return Result{}, errors.New("RouteOrder должен перечислять block, proxy, direct")
	}
	tags := map[string]string{"direct": DirectTag, "proxy": ProxyTag, "block": BlockTag}
	seen := map[string]bool{}
	rules := make([]any, 0, 10)
	// Built-in DNS is tagged separately from application traffic.
	remoteIP := str("RemoteDNSIP", str("RemoteDns", "1.1.1.1"))
	domesticIP := str("DomesticDNSIP", str("DomesticDns", "77.88.8.8"))
	for _, pair := range [][2]string{{remoteIP, ProxyTag}, {domesticIP, DirectTag}} {
		if net.ParseIP(pair[0]) == nil {
			return Result{}, errors.New("DNSIP профиля должен быть IP-адресом")
		}
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{DNSTag}, "ip": []string{pair[0]}, "outboundTag": pair[1]})
	}
	var directSites []string
	for _, kind := range order {
		if tags[kind] == "" || seen[kind] {
			return Result{}, errors.New("RouteOrder должен перечислять block, proxy, direct без повторений")
		}
		seen[kind] = true
		domains, ips := list(kind+"Sites"), list(kind+"Ip")
		if kind == "direct" {
			directSites = domains
		}
		for i, domain := range domains {
			if !strings.Contains(domain, ":") {
				domains[i] = "domain:" + domain
			}
		}
		if len(domains) != 0 {
			rules = append(rules, map[string]any{"type": "field", "domain": domains, "outboundTag": tags[kind]})
		}
		if len(ips) != 0 {
			rules = append(rules, map[string]any{"type": "field", "ip": ips, "outboundTag": tags[kind]})
		}
	}
	global := str("GlobalProxy", "true")
	if global != "true" && global != "false" {
		return Result{}, errors.New("GlobalProxy должен быть true или false")
	}
	final := ProxyTag
	if global == "false" {
		final = DirectTag
	}
	rules = append(rules, map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": final})
	dnsAddress := func(kind, fallback string) (string, error) {
		ip := remoteIP
		if kind == "Domestic" {
			ip = domesticIP
		}
		typ := str(kind+"DNSType", fallback)
		switch strings.ToLower(typ) {
		case "dou", "udp":
			return ip, nil
		case "doh":
			endpoint := str(kind+"DNSDomain", "https://"+ip+"/dns-query")
			u, err := url.Parse(endpoint)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return "", errors.New("некорректный DoH URL профиля")
			}
			return endpoint, nil
		default:
			return "", errors.New("поддерживаются DNS-профили DoH и DoU")
		}
	}
	remote, err := dnsAddress("Remote", "DoH")
	if err != nil {
		return Result{}, err
	}
	domestic, err := dnsAddress("Domestic", "DoU")
	if err != nil {
		return Result{}, err
	}
	hosts := map[string]any{}
	if v := f["dnshosts"]; len(v) != 0 {
		if json.Unmarshal(v, &hosts) != nil {
			fieldErr = true
		}
	}
	// Pin resolver domains to their advertised bootstrap IP. No system resolver
	// is needed to bootstrap DoH itself.
	for _, pair := range [][2]string{{remote, remoteIP}, {domestic, domesticIP}} {
		if u, e := url.Parse(pair[0]); e == nil && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil {
			hosts[u.Hostname()] = pair[1]
		}
	}
	servers := []any{}
	if len(directSites) != 0 {
		servers = append(servers, map[string]any{"address": domestic, "domains": directSites, "skipFallback": true})
	}
	servers = append(servers, remote)
	dns := map[string]any{"tag": DNSTag, "hosts": hosts, "servers": servers, "queryStrategy": "UseIP"}
	fake := str("FakeDNS", "false")
	if fake != "true" && fake != "false" {
		return Result{}, errors.New("FakeDNS должен быть true или false")
	}
	if fake == "true" {
		dns["servers"] = append([]any{"fakedns"}, servers...)
	}
	result := Result{
		Routing: map[string]any{"domainStrategy": strategy, "rules": rules},
		DNS:     dns, FakeDNS: fake == "true",
		GeoIPURL: str("Geoipurl", ""), GeoSiteURL: str("Geositeurl", ""),
	}
	for _, raw := range []string{result.GeoIPURL, result.GeoSiteURL} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return Result{}, errors.New("геобазы профиля должны загружаться по HTTPS")
		}
	}
	if fieldErr {
		return Result{}, errors.New("неверный тип поля в профиле маршрутизации")
	}
	return result, nil
}
