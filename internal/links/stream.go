package links

import (
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"luch/internal/model"
)

func withStream(s model.Server, settings object, q url.Values) model.Server {
	s.Transport = strings.ToLower(first(q.Get("type"), "tcp"))
	if s.Transport == "raw" {
		s.Transport = "tcp"
	}
	if s.Transport == "splithttp" {
		s.Transport = "xhttp"
	}
	defaultSecurity := "none"
	if s.Protocol == "trojan" {
		defaultSecurity = "tls"
	}
	s.Security = strings.ToLower(first(q.Get("security"), defaultSecurity))
	stream := object{"network": s.Transport, "security": s.Security}
	out := object{"protocol": s.Protocol, "settings": settings, "streamSettings": stream}
	switch s.Security {
	case "none":
	case "tls", "reality":
		tls := object{}
		if v := first(q.Get("sni"), q.Get("peer"), q.Get("serverName")); v != "" {
			tls["serverName"] = v
		}
		if v := q.Get("fp"); v != "" {
			tls["fingerprint"] = v
		}
		if v := q.Get("alpn"); v != "" && s.Security == "tls" {
			tls["alpn"] = strings.Split(v, ",")
		}
		if s.Security == "tls" {
			if invalidTLSBoolean(q.Get("allowInsecure")) || invalidTLSBoolean(q.Get("insecure")) {
				key := "insecure"
				if invalidTLSBoolean(q.Get("allowInsecure")) {
					key = "allowInsecure"
				}
				s.Unsupported = parameterReason(key, "некорректное логическое значение TLS")
			}
			if yes(first(q.Get("allowInsecure"), q.Get("insecure"))) {
				tls["allowInsecure"] = true
			}
			stream["tlsSettings"] = tls
		} else {
			tls["fingerprint"] = first(q.Get("fp"), "chrome")
			tls["publicKey"] = q.Get("pbk")
			tls["shortId"] = q.Get("sid")
			tls["spiderX"] = q.Get("spx")
			stream["realitySettings"] = tls
			if q.Get("pbk") == "" {
				s.Unsupported = "Не задан публичный ключ Reality"
			}
		}
	default:
		s.Unsupported = "Режим безопасности не поддерживается"
	}
	switch s.Transport {
	case "tcp":
		if h := q.Get("headerType"); h != "" && h != "none" {
			s.Unsupported = "Маскировка TCP из share-ссылок не поддерживается"
		}
	case "ws", "httpupgrade":
		w := object{"path": first(q.Get("path"), "/")}
		if v := q.Get("host"); v != "" {
			if s.Transport == "ws" {
				w["headers"] = object{"Host": v}
			} else {
				w["host"] = v
			}
		}
		if s.Transport == "ws" {
			stream["wsSettings"] = w
		} else {
			stream["httpupgradeSettings"] = w
		}
	case "grpc":
		g := object{"serviceName": q.Get("serviceName")}
		if v := q.Get("authority"); v != "" {
			g["authority"] = v
		}
		if q.Get("mode") == "multi" || yes(q.Get("multiMode")) {
			g["multiMode"] = true
		}
		stream["grpcSettings"] = g
	case "xhttp":
		x := object{"path": first(q.Get("path"), "/"), "mode": first(q.Get("mode"), "auto")}
		if q.Get("host") != "" {
			x["host"] = q.Get("host")
		}
		if extra := q.Get("extra"); extra != "" {
			var e object
			if json.Unmarshal([]byte(extra), &e) != nil || e == nil {
				s.Unsupported = "Некорректные дополнительные параметры XHTTP"
			} else {
				x["extra"] = e
			}
		}
		stream["xhttpSettings"] = x
		switch q.Get("mode") {
		case "", "auto", "packet-up", "stream-up", "stream-one":
		default:
			s.Unsupported = "Режим XHTTP не поддерживается этой версией Xray"
		}
	case "hysteria", "hysteria2":
		s.Transport = "hysteria"
		stream["network"] = "hysteria"
		stream["hysteriaSettings"] = object{"version": 2, "auth": q.Get("auth")}
		if s.Security != "tls" {
			s.Unsupported = "Транспорт Hysteria2 требует TLS"
		} else {
			stream["tlsSettings"].(object)["alpn"] = []string{"h3"}
		}
	default:
		s.Unsupported = "Транспорт ссылки не поддерживается"
	}
	if s.Security == "reality" && s.Transport != "tcp" && s.Transport != "xhttp" && s.Transport != "grpc" {
		s.Unsupported = "Reality поддерживается только с TCP, XHTTP и gRPC"
	}
	if s.Protocol == "vless" && q.Get("flow") != "" && q.Get("flow") != "xtls-rprx-vision" && q.Get("flow") != "xtls-rprx-vision-udp443" {
		s.Unsupported = "Режим VLESS flow не поддерживается"
	}
	// Apply explicit panel trust constraints before Parse considers the
	// obsolete allowInsecure fallback. A rejected constraint must not migrate
	// to an insecure adapter, nor lose its named diagnostic.
	for _, reason := range panelStreamTLS(s.Security, stream, q) {
		if s.Unsupported == "" {
			s.Unsupported = reason
		} else {
			s.Notes = append(s.Notes, reason)
		}
	}
	// Deterministic, value-free diagnostics. Inspect every occurrence: an
	// empty first value must not hide a later unknown security extension.
	keys := make([]string, 0, len(q))
	for key := range q {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		switch key {
		case "type", "security", "sni", "peer", "serverName", "fp", "alpn", "allowInsecure", "insecure",
			"pbk", "sid", "spx", "headerType", "path", "host", "serviceName", "authority", "mode",
			"multiMode", "extra", "auth", "encryption", "flow", "remarks", "ech", "pqv", "pcs", "vcn":
			continue
		}
		for _, value := range q[key] {
			if value == "" {
				continue
			}
			reason := parameterReason(key, "неизвестное или расширенное управление требует полного JSON-конфига Xray")
			if s.Unsupported == "" {
				s.Unsupported = reason
			} else {
				s.Notes = append(s.Notes, reason)
			}
			break
		}
	}

	s.Outbound = marshal(out)
	return s
}

func yes(s string) bool {
	b, _ := strconv.ParseBool(s)
	return b
}
