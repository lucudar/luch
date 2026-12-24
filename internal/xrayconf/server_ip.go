package xrayconf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"luch/internal/model"
)

// These input errors never include provider hostnames, IPs or configuration.
var (
	ErrInvalidServerIP     = errors.New("неверный ServerIP: нужен IP без зоны")
	ErrInvalidServerIPs    = errors.New("неверный ServerIPs: нужны непустые имена и IP без зоны")
	ErrConflictingServerIP = errors.New("ServerIP и ServerIPs задают разные IP основного сервера")
)

// DialHosts returns the distinct original Xray dial hostnames in stable order:
// selected outbound, its reachable detours, and explicit XHTTP download
// addresses (including extra.downloadSettings). It does not resolve anything,
// inspect payload/headers, or return TLS/HTTP identity names. Invalid provider
// chains and non-Xray bridges return no names; Build remains the validator.
// DNS ASCII case and a terminal dot are equivalent; the first spelling wins.
func DialHosts(s model.Server) []string {
	if s.Unsupported != "" || (s.Core != "" && s.Core != model.CoreXray) {
		return nil
	}
	all, selected, err := providerOutbounds(s)
	if err != nil {
		return nil
	}
	var hosts []string
	seen := map[string]bool{}
	visit := func(container, stream map[string]any) {
		host, _ := container["address"].(string)
		key := endpointKey(host)
		if key == "" || seen[key] {
			return
		}
		if _, isIP := dialIdentityAddress(host); isIP {
			return
		}
		seen[key] = true
		hosts = append(hosts, host)
	}
	walkDialEndpoints(all, selected, visit)
	return hosts
}

// bindServerIPs runs after legacy normalization, before any application
// transport overrides. The only new identity fields are explicit equivalents
// of the pinned core's original implicit defaults.
func bindServerIPs(in Input, all []any, selected map[string]any) ([]string, error) {
	if in.Server.Core != "" && in.Server.Core != model.CoreXray {
		return nil, nil
	}
	parse := func(value string) (string, bool) {
		ip, err := netip.ParseAddr(value)
		return ip.Unmap().String(), err == nil && ip.Zone() == ""
	}
	primary := ""
	if in.ServerIP != "" {
		var ok bool
		primary, ok = parse(in.ServerIP)
		if !ok {
			return nil, ErrInvalidServerIP
		}
	}
	resolved := make(map[string]string, len(in.ServerIPs)+1)
	for host, value := range in.ServerIPs {
		ip, ok := parse(value)
		key := endpointKey(host)
		if key == "" || host != strings.TrimSpace(host) || !ok {
			return nil, ErrInvalidServerIPs
		}
		if previous := resolved[key]; previous != "" && previous != ip {
			return nil, ErrInvalidServerIPs
		}
		resolved[key] = ip
	}
	settings, _ := selected["settings"].(map[string]any)
	host, _ := settings["address"].(string)
	if primary != "" && host != "" {
		key := endpointKey(host)
		if ip := resolved[key]; ip != "" && ip != primary {
			return nil, ErrConflictingServerIP
		}
		resolved[key] = primary
	}
	if len(resolved) == 0 {
		return nil, nil
	}
	used := map[string]bool{}
	walkDialEndpoints(all, selected, func(container, stream map[string]any) {
		host, _ := container["address"].(string)
		ip := resolved[endpointKey(host)]
		if ip == "" {
			return
		}
		if host != ip {
			preserveDialIdentity(stream, host, container["port"])
			container["address"] = ip
		}
		if ip != primary {
			used[ip] = true
		}
	})
	ips := make([]string, 0, len(used))
	for ip := range used {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return ips, nil
}

func mapAt(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}

func stringAt(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func endpointKey(host string) string {
	key := []byte(strings.TrimSuffix(host, "."))
	for i, c := range key {
		if c >= 'A' && c <= 'Z' {
			key[i] += 'a' - 'A'
		}
	}
	return string(key)
}

func streamNetwork(stream map[string]any) string {
	network := stringAt(stream, "network")
	if method := stringAt(stream, "method"); method != "" {
		network = method
	}
	return strings.ToLower(network)
}

// The pinned core selects xhttpSettings over splithttpSettings. With extra
// present it replaces all fields except the outer host/path/mode. Follow only
// that effective downloadSettings, never stale shadowed settings.
func xhttpSettings(stream map[string]any) map[string]any {
	if v := mapAt(stream, "xhttpSettings"); v != nil {
		return v
	}
	return mapAt(stream, "splithttpSettings")
}

func downloadStream(stream map[string]any) map[string]any {
	switch streamNetwork(stream) {
	case "xhttp", "splithttp":
		xhttp := xhttpSettings(stream)
		if extra, present := xhttp["extra"]; present {
			m, _ := extra.(map[string]any)
			return mapAt(m, "downloadSettings")
		}
		return mapAt(xhttp, "downloadSettings")
	default:
		return nil
	}
}

// This is a schema walk, not a recursive JSON rewrite: only actual protocol
// settings.address and XHTTP download stream.address are endpoint slots.
func walkDialEndpoints(all []any, selected map[string]any, visit func(map[string]any, map[string]any)) {
	tags := map[string]map[string]any{}
	for _, raw := range all {
		out := raw.(map[string]any)
		tags[stringAt(out, "tag")] = out
	}
	seen := map[string]bool{}
	var outbound func(map[string]any)
	var stream func(map[string]any, map[string]any)
	stream = func(s, sock map[string]any) {
		if tag := stringAt(sock, "dialerProxy"); tag != "" {
			outbound(tags[tag])
		}
		if download := downloadStream(s); download != nil {
			// An omitted download address does NOT inherit the upload endpoint
			// in v26.12.22. Do not invent an address or security configuration.
			visit(download, download)
			downloadSock := mapAt(download, "sockopt")
			if penetrate, _ := sock["penetrate"].(bool); penetrate {
				// cb0b20e splithttp/dialer.go replaces download socket
				// settings wholesale, including dialerProxy and penetrate.
				downloadSock = sock
			}
			stream(download, downloadSock)
		}
	}
	outbound = func(out map[string]any) {
		if out == nil || seen[stringAt(out, "tag")] {
			return
		}
		seen[stringAt(out, "tag")] = true
		s := mapAt(out, "streamSettings")
		switch stringAt(out, "protocol") {
		case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria":
			visit(mapAt(out, "settings"), s)
		}
		if tag := stringAt(mapAt(out, "proxySettings"), "tag"); tag != "" {
			outbound(tags[tag])
		}
		stream(s, mapAt(s, "sockopt"))
	}
	outbound(selected)
}

// Build emits maps with JSON keys sorted lexically. Xray decodes serverName
// into tagged struct fields case-insensitively, with the last matching key
// winning, including an empty string (null leaves a string field unchanged).
// Use that same effective key, so preserving an implicit default never shadows
// explicit trust with a second spelling. An invalid value must remain invalid.
func serverNameField(settings map[string]any) (key, name string) {
	key = "serverName"
	found := false
	for k, value := range settings {
		if !strings.EqualFold(k, "serverName") || value == nil {
			continue
		}
		v, ok := value.(string)
		if !ok {
			return "", ""
		}
		if !found || k > key {
			key, name, found = k, v, true
		}
	}
	return key, name
}

func preserveDialIdentity(stream map[string]any, original string, port any) {
	if stream == nil {
		return
	}
	original, isIP := dialIdentityAddress(original)
	security := strings.ToLower(stringAt(stream, "security"))
	tlsName, realityName := "", ""
	originalTLSName := ""
	if security == "tls" {
		tls := object(stream, "tlsSettings")
		key, name := serverNameField(tls)
		tlsName = name
		originalTLSName = tlsName
		if tlsName == "" {
			if key != "" {
				tls[key] = original
			}
			tlsName = original
		}
	}
	if security == "reality" {
		reality := object(stream, "realitySettings")
		key, name := serverNameField(reality)
		realityName = name
		if realityName == "" {
			if key != "" {
				reality[key] = original
			}
			realityName = original
		}
	}
	host := tlsName
	if host == "" {
		host = original
	}
	setDefault := func(settings map[string]any, key, value string) {
		if stringAt(settings, key) == "" {
			settings[key] = value
		}
	}
	switch streamNetwork(stream) {
	case "ws", "websocket":
		ws := object(stream, "wsSettings")
		// Legacy headers.Host is consumed by the core only if host is empty.
		for key, value := range mapAt(ws, "headers") {
			if strings.EqualFold(key, "host") && value != "" {
				return
			}
		}
		setDefault(ws, "host", host)
	case "httpupgrade":
		setDefault(object(stream, "httpupgradeSettings"), "host", host)
	case "grpc":
		if originalTLSName != "" {
			setDefault(object(stream, "grpcSettings"), "authority", originalTLSName)
		} else if security != "reality" && !isIP {
			setDefault(object(stream, "grpcSettings"), "authority", original)
		} else if p, ok := port.(float64); ok {
			// With no configured TLS name grpc-go uses the passthrough
			// target, including its port, for an original IP endpoint.
			setDefault(object(stream, "grpcSettings"), "authority", net.JoinHostPort(strings.Trim(original, "[]"), fmt.Sprintf("%.0f", p)))
		}
	case "xhttp", "splithttp":
		xhttp := xhttpSettings(stream)
		if xhttp == nil {
			xhttp = object(stream, "xhttpSettings")
		}
		if tlsName == "" && realityName != "" {
			host = realityName
		}
		setDefault(xhttp, "host", host)
	}
}

// Xray's destination string canonicalizes literal IPs and brackets IPv6, but
// leaves a hostname's spelling intact. Identity defaults use that string,
// unlike the bare IP literals required by the resolved input fields.
func dialIdentityAddress(address string) (string, bool) {
	address = strings.TrimSpace(address)
	if ip := net.ParseIP(strings.Trim(address, "[]")); ip != nil {
		if ip.To4() != nil {
			return ip.String(), true
		}
		return "[" + ip.String() + "]", true
	}
	return address, false
}
