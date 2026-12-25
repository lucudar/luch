// Package xrayconf builds Xray v26.12.22 configuration. It owns local listeners,
// DNS policy and routing; provider configs contribute outbounds, not arbitrary
// listeners, log paths or management APIs.
package xrayconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"luch/internal/brand"
	"luch/internal/model"
	"luch/internal/routing"
)

// TUN addressing. The adapter takes TunAddr4/TunAddr6; the DNS servers are on-link peers in
// the same /30 and /126, so queries to them can only go through the adapter. internal/app
// checks traffic against these after connecting, the kill switch lets them through.
const (
	TunAddr4 = "172.19.0.1/30"
	TunAddr6 = "fdfe:dcba:9876::1/126"
	TunDNS4  = "172.19.0.2"
	TunDNS6  = "fdfe:dcba:9876::2"
)

type Input struct {
	Server    model.Server
	Settings  model.Settings
	Profile   model.RoutingProfile
	SocksPort int
	HTTPPort  int
	User      string
	Pass      string
	APIPort   int
	GeoDir    string
	TunName   string
	LogPath   string
	// ServerIP is the primary endpoint IP captured before TUN changes DNS.
	// Xray dials it without changing the original TLS/HTTP identity. For a
	// second-core bridge it remains only a TUN routing exception.
	ServerIP string
	// ServerIPs maps original dial hostnames to resolved IPs, including
	// separate XHTTP download endpoints and full-config detours. Missing names
	// are left unchanged; an unrelated download host never uses ServerIP.
	// Only ASCII case and a terminal DNS dot are equivalent, not subdomains.
	ServerIPs map[string]string
}

// Build does not start Xray. With GeoDir set, the caller must also set
// XRAY_LOCATION_ASSET=GeoDir on the child process. Without GeoDir, category
// rules are omitted, private CIDRs stay direct, and explicit domain/IP rules
// still apply. This is a degraded, geo-independent first-start policy.
func Build(in Input) ([]byte, error) {
	if in.Server.Unsupported != "" {
		return nil, errors.New("этот сервер не поддерживается: " + in.Server.Unsupported)
	}
	mode := in.Settings.Mode
	if mode == "" {
		mode = "proxy"
	}
	if mode != "proxy" && mode != "tun" {
		return nil, errors.New("режим должен быть proxy или tun")
	}
	if (in.User == "") != (in.Pass == "") {
		return nil, errors.New("для локального прокси нужны и имя, и пароль")
	}
	ports := map[int]bool{}
	for _, p := range []int{in.SocksPort, in.HTTPPort, in.APIPort} {
		if p < 0 || p > 65535 {
			return nil, errors.New("неверный порт локального слушателя")
		}
		if p == 0 {
			continue
		}
		if ports[p] {
			return nil, errors.New("порты локальных слушателей должны различаться")
		}
		ports[p] = true
	}
	if mode == "proxy" && in.SocksPort == 0 && in.HTTPPort == 0 {
		return nil, errors.New("не задан порт локального прокси")
	}
	if mode != "tun" && len(in.Settings.AppRules) != 0 {
		return nil, errors.New("маршрутизация по приложениям доступна только в TUN")
	}
	policy, err := routing.Compile(in.Profile)
	if err != nil {
		return nil, err
	}
	if in.GeoDir == "" {
		withoutGeo(&policy)
	} else {
		encoded, _ := json.Marshal(policy)
		for _, asset := range []struct{ prefix, name string }{{"geoip:", "geoip.dat"}, {"geosite:", "geosite.dat"}} {
			if strings.Contains(string(encoded), asset.prefix) {
				stat, e := os.Stat(filepath.Join(in.GeoDir, asset.name))
				if e != nil || stat.IsDir() || stat.Size() == 0 {
					return nil, fmt.Errorf("нет геобазы %s; загрузите геобазы перед подключением", asset.name)
				}
			}
		}
	}
	outbounds, selected, err := providerOutbounds(in.Server)
	if err != nil {
		return nil, err
	}
	if _, err := bindServerIPs(in, outbounds, selected); err != nil {
		return nil, err
	}
	if in.Settings.HyUpMbps < 0 || in.Settings.HyDownMbps < 0 || in.Settings.HyUpMbps > 1000000 || in.Settings.HyDownMbps > 1000000 {
		return nil, errors.New("неверная скорость Hysteria")
	}
	if selected["protocol"] == "hysteria" {
		quic := object(object(object(selected, "streamSettings"), "finalmask"), "quicParams")
		if quic["congestion"] == nil {
			quic["congestion"] = "bbr"
		}
		if in.Settings.HyUpMbps > 0 || in.Settings.HyDownMbps > 0 {
			quic["congestion"] = "brutal"
			if in.Settings.HyUpMbps > 0 {
				quic["brutalUp"] = fmt.Sprintf("%dmbps", in.Settings.HyUpMbps)
			}
			if in.Settings.HyDownMbps > 0 {
				quic["brutalDown"] = fmt.Sprintf("%dmbps", in.Settings.HyDownMbps)
			}
		}
	}
	if in.Settings.Fingerprint != "" && in.Server.Core != model.CoreSingbox {
		stream := object(selected, "streamSettings")
		security, _ := stream["security"].(string)
		switch security {
		case "tls":
			object(stream, "tlsSettings")["fingerprint"] = in.Settings.Fingerprint
		case "reality":
			object(stream, "realitySettings")["fingerprint"] = in.Settings.Fingerprint
		}
	}
	fragment := in.Settings.Fragment
	if in.Server.Core == model.CoreSingbox {
		// Fragmenting a plaintext SOCKS bridge would not change the remote TLS
		// handshake. Transport-specific policy belongs to the second core.
		fragment = "off"
	}
	switch fragment {
	case "", "off", "auto":
		// "auto" means the probing module may retry with "on"; never silently
		// modify working subscriptions or apply TCP fragmentation to QUIC.
	case "on":
		stream := object(selected, "streamSettings")
		network, _ := stream["network"].(string)
		if network == "hysteria" || network == "quic" || selected["protocol"] == "wireguard" {
			return nil, errors.New("TCP-фрагментация не применима к UDP-транспорту")
		}
		sock := object(stream, "sockopt")
		if v, ok := sock["dialerProxy"]; ok && v != "" {
			return nil, errors.New("фрагментация конфликтует с цепочкой транспорта подписки")
		}
		sock["dialerProxy"] = "luch-fragment"
		outbounds = append(outbounds, map[string]any{"tag": "luch-fragment", "protocol": "freedom", "settings": map[string]any{"fragment": map[string]any{"packets": "tlshello", "length": "100-200", "interval": "10-20"}}})
	default:
		return nil, errors.New("фрагментация должна быть off, auto или on")
	}
	outbounds = append(outbounds,
		map[string]any{"tag": routing.DirectTag, "protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIP"}},
		map[string]any{"tag": routing.BlockTag, "protocol": "blackhole", "settings": map[string]any{}},
		map[string]any{"tag": "luch-dns-out", "protocol": "dns", "settings": map[string]any{}},
	)
	inbounds := []any{}
	sniff := map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
	if policy.FakeDNS {
		sniff["destOverride"] = []string{"http", "tls", "quic", "fakedns"}
		sniff["routeOnly"] = false
	}
	if in.SocksPort != 0 {
		settings := map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"}
		if in.User != "" {
			settings["auth"] = "password"
			settings["accounts"] = []any{map[string]any{"user": in.User, "pass": in.Pass}}
		}
		inbounds = append(inbounds, map[string]any{"tag": "luch-socks", "listen": "127.0.0.1", "port": in.SocksPort, "protocol": "socks", "settings": settings, "sniffing": sniff})
	}
	if in.HTTPPort != 0 {
		settings := map[string]any{}
		if in.User != "" {
			settings["accounts"] = []any{map[string]any{"user": in.User, "pass": in.Pass}}
		}
		inbounds = append(inbounds, map[string]any{"tag": "luch-http", "listen": "127.0.0.1", "port": in.HTTPPort, "protocol": "http", "settings": settings, "sniffing": sniff})
	}
	rules := []any{}
	if mode == "tun" {
		name := in.TunName
		if name == "" {
			name = brand.ID + "0"
		}
		settings := map[string]any{
			"name": name, "mtu": 9000,
			"gateway": []string{TunAddr4, TunAddr6},
			// DNS must be an on-link peer, not the address assigned to our
			// own adapter: Windows would deliver the latter to loopback,
			// bypassing Wintun entirely.
			"dns":                    []string{TunDNS4, TunDNS6},
			"autoSystemRoutingTable": []string{"0.0.0.0/0", "::/0"},
			"autoOutboundsInterface": "auto",
			"autoSystemWfpBlockLeak": []string{"dns", "misconfigtun"},
		}
		// The kill switch is our own WFP guard (internal/tun), for every core. Xray's "all"
		// permits traffic through the TUN only when the local and the next-hop interface are
		// both the TUN; when Windows authorized a flow again it did not match and TCP
		// downloads were aborted (windows-check tunreauth).
		inbounds = append(inbounds, map[string]any{"tag": "luch-tun", "protocol": "tun", "settings": settings, "sniffing": sniff})
		// Retain the original endpoint exception before user/profile rules.
		// A resolved native-Xray domain must NOT grant its entire IP direct
		// access: unrelated sites may share that address (including port443).
		// Xray binds its own dial destination/interface independently of this
		// application routing table. Sing-box retains its legacy IP exception.
		serverIsIP := false
		if addr := strings.TrimSpace(in.Server.Address); addr != "" {
			endpoint := map[string]any{"type": "field", "outboundTag": routing.DirectTag}
			if ip, err := netip.ParseAddr(addr); err == nil {
				serverIsIP = true
				endpoint["ip"] = []string{ip.Unmap().String()}
			} else {
				domain, e := routing.SiteRules([]model.SiteRule{{Value: addr, Action: "direct"}})
				if e != nil {
					return nil, errors.New("неверный адрес сервера для исключения TUN")
				}
				normalized := domain[0].(map[string]any)["domain"].([]string)[0]
				endpoint["domain"] = []string{"full:" + strings.TrimPrefix(normalized, "domain:")}
			}
			rules = append(rules, endpoint)
		}
		if in.ServerIP != "" {
			ip, err := netip.ParseAddr(in.ServerIP)
			if err != nil || ip.Zone() != "" {
				return nil, errors.New("неверный заранее разрешённый адрес сервера")
			}
			if in.Server.Core == model.CoreSingbox || serverIsIP {
				rules = append(rules, map[string]any{"type": "field", "ip": []string{ip.Unmap().String()}, "outboundTag": routing.DirectTag})
			}
		}
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"luch-tun"}, "port": "53", "outboundTag": "luch-dns-out"})
	}
	siteRules, err := routing.SiteRules(in.Settings.SiteRules)
	if err != nil {
		return nil, err
	}
	rules = append(rules, siteRules...)
	if mode == "tun" {
		for _, app := range in.Settings.AppRules {
			tag := map[string]string{"proxy": routing.ProxyTag, "direct": routing.DirectTag, "block": routing.BlockTag}[app.Action]
			if strings.TrimSpace(app.Process) == "" || tag == "" {
				return nil, errors.New("неверное правило приложения")
			}
			rules = append(rules, map[string]any{"type": "field", "process": []string{app.Process}, "outboundTag": tag})
		}
	}
	rules = append(rules, policy.Routing["rules"].([]any)...)
	policy.Routing["rules"] = rules
	logs := map[string]any{"loglevel": "warning", "access": "none", "error": "none"}
	if in.LogPath != "" {
		logs["error"] = in.LogPath
	}
	config := map[string]any{
		"log": logs, "inbounds": inbounds, "outbounds": outbounds,
		"dns": policy.DNS, "routing": policy.Routing,
		"stats":  map[string]any{},
		"policy": map[string]any{"system": map[string]any{"statsOutboundUplink": true, "statsOutboundDownlink": true}},
	}
	if in.APIPort != 0 {
		config["api"] = map[string]any{"tag": "luch-api", "listen": fmt.Sprintf("127.0.0.1:%d", in.APIPort), "services": []string{"StatsService"}}
	}
	if policy.FakeDNS {
		config["fakedns"] = []any{map[string]any{"ipPool": "198.18.0.0/15", "poolSize": 65535}, map[string]any{"ipPool": "fc00::/18", "poolSize": 65535}}
	}
	b, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, errors.New("не удалось сформировать конфигурацию ядра")
	}
	return b, nil
}

func withoutGeo(policy *routing.Result) {
	filter := func(values any) []string {
		var result []string
		var list []string
		switch v := values.(type) {
		case []string:
			list = v
		case []any:
			for _, raw := range v {
				if s, ok := raw.(string); ok {
					list = append(list, s)
				}
			}
		}
		for _, s := range list {
			clean := strings.TrimLeft(s, "!")
			if strings.HasPrefix(clean, "geoip:") || strings.HasPrefix(clean, "geosite:") || strings.HasPrefix(clean, "ext:") || strings.HasPrefix(clean, "ext-") {
				continue
			}
			result = append(result, s)
		}
		return result
	}
	rules := []any{}
	for _, raw := range policy.Routing["rules"].([]any) {
		rule := raw.(map[string]any)
		empty := false
		for _, key := range []string{"domain", "ip"} {
			if v, ok := rule[key]; ok {
				values := filter(v)
				if len(values) == 0 {
					empty = true
					break
				}
				rule[key] = values
			}
		}
		if !empty {
			rules = append(rules, rule)
		}
	}
	private := map[string]any{"type": "field", "ip": []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
	}, "outboundTag": routing.DirectTag}
	// Keep DNS and explicit profile precedence. LAN is the final exception
	// before the catch-all, never a silent change to a block rule.
	if len(rules) > 0 {
		last := rules[len(rules)-1]
		rules = append(rules[:len(rules)-1], private, last)
	} else {
		rules = append(rules, private)
	}
	policy.Routing["rules"] = rules
	servers := []any{}
	for _, raw := range policy.DNS["servers"].([]any) {
		if server, ok := raw.(map[string]any); ok {
			if v, exists := server["domains"]; exists {
				domains := filter(v)
				if len(domains) == 0 {
					continue
				}
				server["domains"] = domains
			}
		}
		servers = append(servers, raw)
	}
	policy.DNS["servers"] = servers
}

func object(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	v := map[string]any{}
	m[key] = v
	return v
}

func providerOutbounds(server model.Server) ([]any, map[string]any, error) {
	var chosen map[string]any
	if len(server.Outbound) != 0 {
		if json.Unmarshal(server.Outbound, &chosen) != nil || chosen == nil {
			return nil, nil, errors.New("повреждён outbound сервера")
		}
	}
	all := []map[string]any{}
	if len(server.FullConfig) != 0 {
		var full struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		if json.Unmarshal(server.FullConfig, &full) != nil || len(full.Outbounds) == 0 {
			return nil, nil, errors.New("полный конфиг не содержит outbounds")
		}
		all = full.Outbounds
	}
	if chosen == nil {
		for _, item := range all {
			proto, _ := item["protocol"].(string)
			if proto != "freedom" && proto != "blackhole" && proto != "dns" && proto != "" {
				chosen = item
				break
			}
		}
	}
	if chosen == nil {
		return nil, nil, errors.New("не выбран прокси-outbound сервера")
	}
	// Do not mutate the same map kept in all: it still has its original tag
	// when the selected provider outbound is removed from that slice.
	cloned := make(map[string]any, len(chosen))
	for k, v := range chosen {
		cloned[k] = v
	}
	chosen = cloned
	proto, _ := chosen["protocol"].(string)
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "wireguard":
	default:
		return nil, nil, errors.New("протокол outbound не поддерживается выбранным ядром")
	}
	oldTag, _ := chosen["tag"].(string)
	chosen["tag"] = routing.ProxyTag
	output := []any{chosen}
	tags := map[string]bool{routing.ProxyTag: true, routing.DirectTag: true, routing.BlockTag: true, "luch-dns-out": true, "luch-fragment": true, "luch-api": true}
	for _, item := range all {
		tag, _ := item["tag"].(string)
		if tag == oldTag && oldTag != "" {
			continue
		}
		if tag == "" {
			continue
		} // unused anonymous provider outbounds
		if tags[tag] {
			return nil, nil, errors.New("конфликт тегов полного конфига с локальным клиентом")
		}
		tags[tag] = true
		output = append(output, item)
	}
	// Keep outbound detours from full configs, adjusting references to the
	// selected outbound's original tag without copying provider routing.
	for _, raw := range output {
		item := raw.(map[string]any)
		if err := normalizeLegacy(item); err != nil {
			return nil, nil, err
		}
		if ps, ok := item["proxySettings"].(map[string]any); ok {
			if ps["tag"] == oldTag && oldTag != "" {
				ps["tag"] = routing.ProxyTag
			}
			tag, _ := ps["tag"].(string)
			if tag == "" || !tags[tag] {
				return nil, nil, errors.New("не найдена цепочка outbound полного конфига")
			}
		}
		if stream, ok := item["streamSettings"].(map[string]any); ok {
			if sock, ok := stream["sockopt"].(map[string]any); ok {
				if sock["dialerProxy"] == oldTag && oldTag != "" {
					sock["dialerProxy"] = routing.ProxyTag
				}
				if tag, ok := sock["dialerProxy"].(string); ok && tag != "" && !tags[tag] {
					return nil, nil, errors.New("не найден транспорт цепочки полного конфига")
				}
			}
		}
	}
	edges := map[string][]string{}
	for _, raw := range output {
		item := raw.(map[string]any)
		tag, _ := item["tag"].(string)
		if ps, ok := item["proxySettings"].(map[string]any); ok {
			if dep, ok := ps["tag"].(string); ok && dep != "" {
				edges[tag] = append(edges[tag], dep)
			}
		}
		if stream, ok := item["streamSettings"].(map[string]any); ok {
			if sock, ok := stream["sockopt"].(map[string]any); ok {
				if dep, ok := sock["dialerProxy"].(string); ok && dep != "" {
					edges[tag] = append(edges[tag], dep)
				}
			}
		}
	}
	state := map[string]int{}
	var visit func(string) bool
	visit = func(tag string) bool {
		if state[tag] == 1 {
			return false
		}
		if state[tag] == 2 {
			return true
		}
		state[tag] = 1
		for _, dep := range edges[tag] {
			if !visit(dep) {
				return false
			}
		}
		state[tag] = 2
		return true
	}
	for tag := range edges {
		if !visit(tag) {
			return nil, nil, errors.New("обнаружена циклическая цепочка outbound полного конфига")
		}
	}
	return output, chosen, nil
}

// v26.12.22 removed the pre-2026 nested outbound schema. A single endpoint /
// account can be translated losslessly. Ambiguous multi-account configs are
// rejected rather than silently selecting someone else's credentials.
func normalizeLegacy(out map[string]any) error {
	proto, _ := out["protocol"].(string)
	var key string
	switch proto {
	case "vless", "vmess":
		key = "vnext"
	case "trojan", "shadowsocks", "http", "socks":
		key = "servers"
	default:
		return nil
	}
	settings, ok := out["settings"].(map[string]any)
	if !ok {
		return errors.New("outbound не содержит settings")
	}
	raw, present := settings[key]
	if !present {
		return nil
	}
	entries, ok := raw.([]any)
	if !ok || len(entries) != 1 {
		return errors.New("старый outbound с несколькими серверами нельзя однозначно преобразовать")
	}
	endpoint, ok := entries[0].(map[string]any)
	if !ok {
		return errors.New("неверный формат старого outbound")
	}
	flat := map[string]any{}
	for k, v := range settings {
		if k != key {
			flat[k] = v
		}
	}
	for k, v := range endpoint {
		if k != "users" {
			flat[k] = v
		}
	}
	if users, present := endpoint["users"]; present {
		list, ok := users.([]any)
		if !ok || len(list) > 1 || ((proto == "vless" || proto == "vmess") && len(list) != 1) {
			return errors.New("старый outbound с несколькими пользователями нельзя однозначно преобразовать")
		}
		if len(list) == 1 {
			user, ok := list[0].(map[string]any)
			if !ok {
				return errors.New("неверный формат пользователя outbound")
			}
			for k, v := range user {
				flat[k] = v
			}
		}
	}
	if n, ok := flat["alterId"].(float64); ok && n != 0 {
		return errors.New("старый VMess alterId не поддерживается современным ядром")
	}
	delete(flat, "alterId") // modern VMess is AEAD-only
	out["settings"] = flat
	return nil
}
