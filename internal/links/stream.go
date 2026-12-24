package links

import (
	"encoding/json"
	"net/url"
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
				s.Unsupported = "Некорректный параметр проверки TLS"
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
	// Do not silently discard options that would materially change security or
	// routing. Full Xray JSON remains available for advanced settings.
	for _, key := range []string{"ech", "pqv", "pcs", "vcn", "fm", "fragmentPackets", "fragmentLength", "fragmentInterval", "sockopt", "mux", "sit", "sil"} {
		if q.Get(key) != "" {
			s.Unsupported = "Расширенные параметры ссылки требуют полного JSON-конфига Xray"
		}
	}
	for key, values := range q {
		switch key {
		case "type", "security", "sni", "peer", "serverName", "fp", "alpn", "allowInsecure", "insecure",
			"pbk", "sid", "spx", "headerType", "path", "host", "serviceName", "authority", "mode",
			"multiMode", "extra", "auth", "encryption", "flow", "remarks":
		default:
			if len(values) != 0 && values[0] != "" {
				s.Unsupported = "Неизвестные или расширенные параметры ссылки требуют полного JSON-конфига Xray"
			}
		}
	}
	s.Outbound = marshal(out)
	return s
}

func yes(s string) bool {
	b, _ := strconv.ParseBool(s)
	return b
}
