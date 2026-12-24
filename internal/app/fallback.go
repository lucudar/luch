package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/prober"
)

// fallbackBuild is a minimal Xray config used until internal/xrayconf is wired in, and in
// engine tests: SOCKS with password, HTTP for the system proxy, stats API, the server as
// "proxy", private networks direct, and the geo rules of the built-in profile when the
// databases exist.
func fallbackBuild(in BuildInput) ([]byte, error) {
	ob, err := prober.ProxyOutbound(in.Server)
	if err != nil {
		return nil, err
	}
	ob["tag"] = "proxy"
	inbounds := []any{
		map[string]any{"tag": "socks-in", "listen": "127.0.0.1", "port": in.SocksPort, "protocol": "socks",
			"settings": map[string]any{"auth": "password", "udp": true,
				"accounts": []any{map[string]any{"user": in.User, "pass": in.Pass}}},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}},
		map[string]any{"tag": "http-in", "listen": "127.0.0.1", "port": in.HTTPPort, "protocol": "http",
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls"}, "routeOnly": true}},
		map[string]any{"tag": "api", "listen": "127.0.0.1", "port": in.APIPort, "protocol": "dokodemo-door",
			"settings": map[string]any{"address": "127.0.0.1"}},
	}
	if in.TunName != "" {
		inbounds = append(inbounds, map[string]any{"tag": "tun-in", "port": 0, "protocol": "tun",
			"settings": map[string]any{"name": in.TunName, "mtu": 1500,
				"gateway":                []string{defaultTunNet().addr4.String(), defaultTunNet().addr6.String()},
				"dns":                    []string{defaultTunNet().dns4().String()},
				"autoSystemRoutingTable": []string{"0.0.0.0/0", "::/0"},
				"autoOutboundsInterface": "auto"},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}})
	}
	rules := []any{
		map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
		map[string]any{"type": "field", "ip": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10"}, "outboundTag": "direct"},
	}
	if in.GeoDir != "" {
		rules = append(rules,
			map[string]any{"type": "field", "domain": []string{"geosite:category-ru"}, "outboundTag": "direct"},
			map[string]any{"type": "field", "ip": []string{"geoip:direct"}, "outboundTag": "direct"})
	}
	cfg := map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"stats":    map[string]any{},
		"api":      map[string]any{"tag": "api", "services": []string{"StatsService"}},
		"policy":   map[string]any{"system": map[string]any{"statsOutboundUplink": true, "statsOutboundDownlink": true}},
		"inbounds": inbounds,
		"outbounds": []any{ob,
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"}},
		"routing": map[string]any{"domainStrategy": "AsIs", "rules": rules},
	}
	return json.MarshalIndent(cfg, "", " ")
}

func fallbackBuiltIn() model.RoutingProfile {
	return model.RoutingProfile{ID: "builtin", Name: "Россия напрямую (roscomvpn)", BuiltIn: true, Raw: json.RawMessage(`{}`)}
}

func fallbackParseProfile(text string) (model.RoutingProfile, error) {
	if !json.Valid([]byte(text)) {
		return model.RoutingProfile{}, errors.New("профиль маршрутизации не читается")
	}
	return model.RoutingProfile{ID: "p-" + prober.RandomToken(4), Name: "Импортированный профиль", Raw: json.RawMessage(text)}, nil
}

func fallbackGeoURLs(model.RoutingProfile) (GeoURLs, error) {
	return GeoURLs{GeoIP: core.GeoIPLatest, GeoSite: core.GeoSiteLatest}, nil
}

// geoReady reports whether both databases are in dir.
func geoReady(dir string) bool {
	for _, n := range []string{"geoip.dat", "geosite.dat"} {
		if st, err := os.Stat(filepath.Join(dir, n)); err != nil || st.Size() == 0 {
			return false
		}
	}
	return true
}

var _ = fmt.Sprintf
