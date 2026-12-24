// Package singconf builds an isolated sing-box v1.14.11 adapter. Xray owns
// listeners exposed to applications, DNS policy, TUN and routing; sing-box only
// carries its authenticated loopback SOCKS traffic to the selected VPN server.
package singconf

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"unicode"

	"luch/internal/model"
)

type Input struct {
	Server    model.Server
	SocksPort int
	User      string
	Pass      string
	Settings  model.Settings
	LogPath   string
	// BindInterface is selected by the engine before Xray's TUN starts.
	// Auto-detection after TUN starts could select that TUN and create a loop.
	BindInterface string
	// ServerIP is resolved by the engine before TUN changes OS DNS/WFP.
	// The original domain remains the TLS identity. No DNS query is necessary
	// to reconnect this adapter while Xray's WFP DNS protection is active.
	ServerIP string
}

// Build accepts only a standalone outbound, never provider inbounds, routing,
// DNS, filesystem directives or outbound chains. The caller must validate the
// result with the pinned binary before starting either core.
func Build(in Input) ([]byte, error) {
	if in.Server.Unsupported != "" {
		return nil, errors.New("этот сервер не поддерживается: " + in.Server.Unsupported)
	}
	if in.Server.Core != "" && in.Server.Core != model.CoreSingbox {
		return nil, errors.New("для этого сервера выбрано другое ядро")
	}
	if in.SocksPort < 1 || in.SocksPort > 65535 || in.User == "" || in.Pass == "" {
		return nil, errors.New("для моста sing-box нужны локальный порт, имя и пароль")
	}
	if in.Settings.Mode != "" && in.Settings.Mode != "proxy" && in.Settings.Mode != "tun" {
		return nil, errors.New("режим должен быть proxy или tun")
	}
	if in.Settings.Mode == "tun" && strings.TrimSpace(in.BindInterface) == "" {
		return nil, errors.New("не найден физический сетевой адаптер для sing-box; подключение TUN отменено во избежание петли")
	}
	if strings.IndexFunc(in.BindInterface, unicode.IsControl) >= 0 || len(in.BindInterface) > 256 {
		return nil, errors.New("неверное имя физического сетевого адаптера")
	}
	if in.Settings.HyUpMbps < 0 || in.Settings.HyDownMbps < 0 ||
		in.Settings.HyUpMbps > 1000000 || in.Settings.HyDownMbps > 1000000 {
		return nil, errors.New("неверная скорость Hysteria")
	}
	switch in.Settings.Fragment {
	case "", "off", "auto", "on":
	default:
		return nil, errors.New("фрагментация должна быть off, auto или on")
	}
	var out map[string]any
	if len(in.Server.SingBox) > 8<<20 || json.Unmarshal(in.Server.SingBox, &out) != nil || out == nil {
		return nil, errors.New("повреждён outbound sing-box")
	}
	if err := validateOutbound(out); err != nil {
		return nil, err
	}
	if in.ServerIP != "" {
		ip, err := netip.ParseAddr(in.ServerIP)
		if err != nil || ip.Zone() != "" {
			return nil, errors.New("неверный заранее разрешённый адрес сервера")
		}
		if tls, ok := out["tls"].(map[string]any); ok {
			host, _ := out["server"].(string)
			if name, _ := tls["server_name"].(string); name == "" {
				// Preserve verification of the original domain/IP, not the
				// engine's transient resolved address.
				tls["server_name"] = host
			}
		}
		out["server"] = ip.Unmap().String()
	} else if in.Settings.Mode == "tun" {
		host, _ := out["server"].(string)
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, errors.New("до запуска TUN нужно разрешить адрес сервера sing-box")
		}
	}
	kind, _ := out["type"].(string)
	if tcpTLS(out) {
		tls := out["tls"].(map[string]any)
		if in.Settings.Fingerprint != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": in.Settings.Fingerprint}
		}
		if in.Settings.Fragment == "on" {
			tls["fragment"] = true
		}
	}
	if kind == "hysteria" || kind == "hysteria2" {
		for _, hint := range []struct {
			key, legacy   string
			set, fallback int
		}{
			{"up_mbps", "up", in.Settings.HyUpMbps, 20},
			{"down_mbps", "down", in.Settings.HyDownMbps, 50},
		} {
			if hint.set > 0 {
				delete(out, hint.legacy)
				out[hint.key] = hint.set
			} else if kind == "hysteria" {
				// HY1 always uses Brutal and requires speeds. Respect provider
				// hints; the declared, conservative fallback is only for HY1.
				if _, ok := out[hint.legacy]; !ok {
					if n, ok := out[hint.key].(float64); !ok || n <= 0 {
						out[hint.key] = hint.fallback
					}
				}
			}
		}
	}
	out["tag"] = "luch-sing-proxy"
	// These controls come exclusively from our engine, never the subscription.
	dns := map[string]any{"type": "local", "tag": "luch-bootstrap", "prefer_go": true}
	route := map[string]any{"final": "luch-sing-proxy", "default_domain_resolver": "luch-bootstrap"}
	if in.BindInterface != "" {
		route["default_interface"] = in.BindInterface
		out["bind_interface"] = in.BindInterface
		dns["bind_interface"] = in.BindInterface
	}
	log := map[string]any{"disabled": true}
	if in.LogPath != "" {
		// The engine owns this path and redacts the child output; it must never
		// use a path supplied by a subscription.
		log = map[string]any{"level": "warn", "output": in.LogPath, "timestamp": true}
	}
	config := map[string]any{
		"log": log,
		"dns": map[string]any{"servers": []any{dns}, "final": "luch-bootstrap"},
		"inbounds": []any{map[string]any{
			"type": "socks", "tag": "luch-sing-in", "listen": "127.0.0.1", "listen_port": in.SocksPort,
			"users": []any{map[string]any{"username": in.User, "password": in.Pass}},
		}},
		"outbounds": []any{out},
		"route":     route,
	}
	b, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, errors.New("не удалось сформировать конфигурацию sing-box")
	}
	return b, nil
}

// Notes reports global transport settings that this adapter cannot apply.
// The engine adds these to the selected server's visible notes/status; a
// plaintext local bridge must not masquerade as a fragmented remote transport.
func Notes(server model.Server, settings model.Settings) []string {
	var out map[string]any
	if json.Unmarshal(server.SingBox, &out) != nil {
		return nil
	}
	if tcpTLS(out) {
		return nil
	}
	var notes []string
	if settings.Fragment == "on" {
		notes = append(notes, "TCP-фрагментация не применяется к выбранному протоколу sing-box")
	}
	if settings.Fingerprint != "" {
		notes = append(notes, "Отпечаток TLS из настроек не применяется к выбранному протоколу sing-box")
	}
	return notes
}

func tcpTLS(out map[string]any) bool {
	switch out["type"] {
	case "vless", "vmess", "trojan":
		tls, ok := out["tls"].(map[string]any)
		return ok && tls["enabled"] == true
	}
	return false
}

// Bridge returns the Xray SOCKS outbound for a running sing-box adapter.
// Original endpoint metadata is retained for TUN bypass rules; no provider
// FullConfig or Xray outbound is allowed to override the local bridge.
func Bridge(server model.Server, port int, user, pass string) (model.Server, error) {
	if port < 1 || port > 65535 || user == "" || pass == "" {
		return model.Server{}, errors.New("неверные параметры локального моста sing-box")
	}
	if server.Unsupported != "" {
		return model.Server{}, errors.New("сервер не поддерживается")
	}
	out := map[string]any{
		"protocol": "socks",
		"settings": map[string]any{"address": "127.0.0.1", "port": port, "user": user, "pass": pass},
	}
	server.Outbound, _ = json.Marshal(out)
	server.FullConfig = nil
	server.Core = model.CoreSingbox
	return server, nil
}

func validateOutbound(out map[string]any) error {
	kind, _ := out["type"].(string)
	fields := map[string]string{
		"hysteria":    "server_ports hop_interval up down up_mbps down_mbps obfs auth auth_str network tls stream_receive_window connection_receive_window max_concurrent_streams disable_path_mtu_discovery initial_packet_size max_packet_size idle_timeout keep_alive_period",
		"hysteria2":   "server_ports hop_interval hop_interval_max up_mbps down_mbps obfs password network tls bbr_profile disable_chrome_parrot stream_receive_window connection_receive_window max_concurrent_streams disable_path_mtu_discovery initial_packet_size max_packet_size idle_timeout keep_alive_period",
		"tuic":        "uuid password congestion_control udp_relay_mode udp_over_stream zero_rtt_handshake heartbeat network tls stream_receive_window connection_receive_window max_concurrent_streams disable_path_mtu_discovery initial_packet_size max_packet_size idle_timeout keep_alive_period",
		"anytls":      "password idle_session_check_interval idle_session_timeout min_idle_session tls",
		"shadowsocks": "method password plugin plugin_opts network udp_over_tcp multiplex",
		"trojan":      "password network tls multiplex transport",
		"vless":       "uuid flow network tls packet_encoding multiplex transport",
		"vmess":       "uuid security alter_id global_padding authenticated_length network tls packet_encoding multiplex transport",
		"socks":       "version username password network udp_over_tcp",
		"http":        "username password path headers tls",
		"naive":       "username password insecure_concurrency extra_headers tls quic congestion_control udp_over_tcp",
		"ssh":         "user password private_key private_key_passphrase host_key host_key_algorithms client_version",
	}
	extra, ok := fields[kind]
	if !ok {
		return errors.New("протокол sing-box не поддерживается как самостоятельный сервер")
	}
	allowed := " type tag server server_port connect_timeout tcp_fast_open tcp_multi_path udp_fragment " + extra + " "
	for key := range out {
		if !strings.Contains(allowed, " "+key+" ") {
			return errors.New("outbound sing-box содержит неподдерживаемое поле или внешнюю цепочку")
		}
	}
	host, _ := out["server"].(string)
	if strings.TrimSpace(host) == "" || len(host) > 253 || strings.ContainsAny(host, "/\\?#@ \t\r\n") {
		return errors.New("неверный адрес сервера sing-box")
	}
	if p, ok := out["server_port"].(float64); ok {
		if p != float64(int(p)) || p < 1 || p > 65535 {
			return errors.New("неверный порт сервера sing-box")
		}
	} else if _, ok := out["server_ports"]; !ok {
		return errors.New("не задан порт сервера sing-box")
	}
	// No nested imported option may refer to a local file, namespace or
	// network adapter. This also protects future protocol-specific structures.
	var safe func(any, int) bool
	safe = func(v any, depth int) bool {
		if depth > 24 {
			return false
		}
		switch x := v.(type) {
		case map[string]any:
			for k, item := range x {
				if strings.HasSuffix(k, "_path") || strings.HasSuffix(k, "_file") {
					return false
				}
				switch k {
				case "detour", "domain_resolver", "bind_interface", "inet4_bind_address", "inet6_bind_address", "routing_mark", "netns", "http_client", "download_url", "certificate_provider":
					return false
				}
				if !safe(item, depth+1) {
					return false
				}
			}
		case []any:
			for _, item := range x {
				if !safe(item, depth+1) {
					return false
				}
			}
		}
		return true
	}
	if !safe(out, 0) {
		return errors.New("outbound sing-box ссылается на локальный файл или системные настройки")
	}
	if plugin, _ := out["plugin"].(string); plugin != "" {
		// sing-box implements only these SIP003 plugins internally. Never let
		// an arbitrary subscription choose a child executable.
		if plugin != "obfs-local" && plugin != "v2ray-plugin" {
			return errors.New("внешний плагин Shadowsocks не поддерживается")
		}
	}
	switch kind {
	case "hysteria", "hysteria2", "tuic", "anytls", "naive":
		tls, ok := out["tls"].(map[string]any)
		if !ok || tls["enabled"] != true {
			return errors.New("для этого протокола sing-box требуется TLS")
		}
	case "ssh":
		if keys, ok := out["host_key"]; !ok || keys == nil || keys == "" {
			return errors.New("для SSH нужен ключ проверки сервера")
		}
	}
	return nil
}
