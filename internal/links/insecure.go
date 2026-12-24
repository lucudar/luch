package links

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"luch/internal/model"
)

// Pinned Xray removed allowInsecure. Never emit a working-looking configuration
// with that removed switch: translate only the exact portable subset, otherwise
// keep the original visible but Unsupported. This is not a general core converter.
func insecureFallback(s model.Server) model.Server {
	reject := func() model.Server {
		s.Unsupported = "Отключение проверки TLS с этими параметрами Xray нельзя безопасно перенести в sing-box"
		return s
	}
	if s.Unsupported != "" {
		// A prior named validation failure is authoritative. Do not hide
		// its parameter or attempt to migrate an already rejected peer.
		return s
	}
	if len(s.FullConfig) > 0 {
		if !singleXrayProxy(s.FullConfig) {
			return reject()
		}
		s.FullConfig = nil
		s.Notes = append(s.Notes, "Из полного конфига импортирован только сервер; DNS, маршруты и входящие подключения не импортируются")
	}
	var x object
	if json.Unmarshal(s.Outbound, &x) != nil {
		return reject()
	}
	if extraKeys(x, "protocol", "settings", "streamSettings", "tag") {
		return reject()
	}
	ep, st := mapping(x["settings"]), mapping(x["streamSettings"])
	if extraKeys(st, "network", "security", "tlsSettings", "wsSettings", "grpcSettings", "httpupgradeSettings", "hysteriaSettings", "finalmask") {
		return reject()
	}
	xt := mapping(st["tlsSettings"])
	if extraKeys(xt, "serverName", "allowInsecure", "alpn", "fingerprint") {
		return reject()
	}
	tls := object{"enabled": true, "insecure": true}
	if v := str(xt["serverName"]); v != "" {
		tls["server_name"] = v
	}
	if xt["alpn"] != nil {
		tls["alpn"] = xt["alpn"]
	}
	if v := str(xt["fingerprint"]); v != "" {
		tls["utls"] = object{"enabled": true, "fingerprint": v}
	}
	o := object{"type": s.Protocol, "server": s.Address, "server_port": s.Port, "tls": tls}
	switch s.Protocol {
	case "vless":
		if extraKeys(ep, "address", "port", "id", "encryption", "flow") || str(ep["encryption"]) != "" && str(ep["encryption"]) != "none" {
			return reject()
		}
		o["uuid"] = ep["id"]
		if ep["flow"] != nil {
			if str(ep["flow"]) != "" && str(ep["flow"]) != "xtls-rprx-vision" {
				return reject()
			}
			o["flow"] = ep["flow"]
		}
	case "vmess":
		if extraKeys(ep, "address", "port", "id", "security") {
			return reject()
		}
		o["uuid"], o["security"] = ep["id"], ep["security"]
	case "trojan":
		if extraKeys(ep, "address", "port", "password") {
			return reject()
		}
		o["password"] = ep["password"]
	case "socks", "http":
		if extraKeys(ep, "address", "port", "user", "pass") {
			return reject()
		}
		if ep["user"] != nil {
			o["username"], o["password"] = ep["user"], ep["pass"]
		}
		if s.Protocol == "socks" {
			// sing-box SOCKS outbound has no TLS option.
			return reject()
		}
	case "hysteria2":
		if extraKeys(ep, "address", "port", "version") {
			return reject()
		}
		h := mapping(st["hysteriaSettings"])
		if extraKeys(h, "version", "auth") || str(h["version"]) != "2" {
			return reject()
		}
		o["password"] = h["auth"]
		if tls["utls"] != nil {
			// Xray's Hysteria dialer uses Go TLS, not its TCP uTLS
			// fingerprint. Keep that inert metadata on the adapter without
			// accidentally enabling uTLS for QUIC.
			mapping(tls["utls"])["enabled"] = false
			if !slices.Contains(s.Notes, hyQUICFingerprintNote) {
				s.Notes = append(s.Notes, hyQUICFingerprintNote)
			}
		}
		if fm := mapping(st["finalmask"]); len(fm) > 0 {
			if extraKeys(fm, "udp", "quicParams") {
				return reject()
			}
			qp := mapping(fm["quicParams"])
			if extraKeys(qp, "congestion", "brutalUp", "brutalDown") {
				return reject()
			}
			if cc := str(qp["congestion"]); cc != "" && cc != "bbr" && cc != "brutal" {
				return reject()
			}
			if qp["congestion"] == "brutal" {
				for key, v := range qp {
					if key == "brutalUp" || key == "brutalDown" {
						n, err := strconv.Atoi(strings.TrimSuffix(str(v), "mbps"))
						if err != nil || n <= 0 {
							return reject()
						}
						if key == "brutalUp" {
							o["up_mbps"] = n
						} else {
							o["down_mbps"] = n
						}
					}
				}
			}
			masks, _ := fm["udp"].([]any)
			for _, v := range masks {
				m := mapping(v)
				settings := mapping(m["settings"])
				switch str(m["type"]) {
				case "salamander":
					if extraKeys(settings, "password") {
						return reject()
					}
					o["obfs"] = object{"type": "salamander", "password": settings["password"]}
				case "udphop":
					if extraKeys(settings, "mode", "interval", "remotePorts") || settings["mode"] != "intervalRemote" {
						return reject()
					}
					ports, ok := hoppingPorts(str(settings["remotePorts"]))
					if !ok {
						return reject()
					}
					delete(o, "server_port")
					o["server_ports"] = ports
					o["hop_interval"] = str(settings["interval"]) + "s"
				default:
					return reject()
				}
			}
		}
	default:
		return reject()
	}
	switch s.Transport {
	case "", "tcp", "raw":
	case "ws":
		w := mapping(st["wsSettings"])
		if extraKeys(w, "path", "headers") {
			return reject()
		}
		t := object{"type": "ws"}
		for key, v := range w {
			t[key] = v
		}
		o["transport"] = t
	case "grpc":
		g := mapping(st["grpcSettings"])
		if extraKeys(g, "serviceName", "authority", "multiMode") || str(g["authority"]) != "" || g["multiMode"] == true {
			return reject()
		}
		o["transport"] = object{"type": "grpc", "service_name": str(g["serviceName"])}
	case "httpupgrade":
		h := mapping(st["httpupgradeSettings"])
		if extraKeys(h, "host", "path") {
			return reject()
		}
		o["transport"] = object{"type": "httpupgrade", "host": str(h["host"]), "path": str(h["path"])}
	case "hysteria":
		if s.Protocol != "hysteria2" {
			return reject()
		}
	default:
		return reject()
	}
	// An otherwise supported transport cannot smuggle masks on TCP protocols.
	if s.Protocol != "hysteria2" && (st["finalmask"] != nil || st["hysteriaSettings"] != nil) {
		return reject()
	}
	s.Core, s.SingBox, s.Outbound, s.FullConfig = "singbox", marshal(o), nil, nil
	if s.Protocol == "hysteria2" {
		s.Transport = "quic"
	}
	return s
}

func extraKeys(m object, keys ...string) bool {
	for key := range m {
		found := false
		for _, allowed := range keys {
			if key == allowed {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	return false
}

// Protect format normalization from underscore/hyphen boolean aliases being
// misread as an absent value. Unknown strings must not turn into false.
func invalidTLSBoolean(v string) bool {
	switch strings.ToLower(v) {
	case "", "true", "false", "1", "0", "t", "f":
		return false
	}
	return true
}

// Full Xray envelopes may be used only as containers for exactly one
// independent proxy. The narrow converter then rejects all unsupported fields
// (including proxySettings/sockopt/dialerProxy), not silently losing a chain.
func singleXrayProxy(raw json.RawMessage) bool {
	var full struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if json.Unmarshal(raw, &full) != nil {
		return false
	}
	count := 0
	for _, raw := range full.Outbounds {
		var o object
		if json.Unmarshal(raw, &o) != nil {
			return false
		}
		switch str(o["protocol"]) {
		case "freedom", "blackhole", "dns":
		default:
			count++
		}
	}
	return count == 1
}
