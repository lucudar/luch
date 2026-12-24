package links

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"luch/internal/model"
)

func share(raw string) model.Server {
	scheme := strings.ToLower(strings.SplitN(raw, "://", 2)[0])
	if scheme == "hy2" || scheme == "hysteria2" || scheme == "hy" || scheme == "hysteria" {
		var ok bool
		raw, ok = normalizeHoppingURI(raw)
		if !ok {
			return rejected(scheme, "Некорректный список портов Hysteria", raw)
		}
	}
	if scheme == "naive+https" {
		return naiveURI(raw)
	}
	if scheme == "hysteria" || scheme == "hy" || scheme == "tuic" || scheme == "anytls" || scheme == "shadowtls" || scheme == "ssh" {
		return singURI(raw)
	}
	if scheme == "vmess" {
		return vmess(raw)
	}
	if scheme == "ss" {
		return shadowsocks(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return rejected("unknown", "Некорректная ссылка сервера", raw)
	}
	s := model.Server{Protocol: scheme, Name: u.Fragment}
	switch scheme {
	case "vless", "trojan", "socks", "socks5", "http", "https", "hysteria2", "hy2":
	default:
		s.Protocol = "unknown"
		s.Unsupported = "Протокол ссылки не поддерживается"
		s.ID = digest([]byte(raw))
		return s
	}
	s.Address, s.Port = u.Hostname(), port(u.Port())
	if s.Port == 0 && u.Port() == "" {
		switch scheme {
		case "http":
			s.Port = 80
		case "https", "trojan", "hysteria2", "hy2":
			s.Port = 443
		case "socks", "socks5":
			s.Port = 1080
		}
	}
	if !endpoint(s.Address, s.Port) {
		s.Unsupported = "Некорректный адрес или порт сервера"
		return s
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		s.Unsupported = "Некорректные параметры ссылки сервера"
		return s
	}
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
		if scheme == "socks" || scheme == "socks5" {
			if _, hasPassword := u.User.Password(); !hasPassword {
				if decoded, ok := unbase64(user); ok && strings.Contains(string(decoded), ":") {
					user, pass, _ = strings.Cut(string(decoded), ":")
				}
			}
		}
	}
	if scheme == "hysteria2" || scheme == "hy2" {
		return hy2URI(raw)
	}
	var settings object
	switch scheme {
	case "vless":
		if user == "" {
			s.Unsupported = "Не задан идентификатор пользователя"
			return s
		}
		usr := object{"id": user, "encryption": first(q.Get("encryption"), "none")}
		if q.Get("flow") != "" {
			usr["flow"] = q.Get("flow")
		}
		usr["address"], usr["port"] = s.Address, s.Port
		settings = usr
	case "trojan":
		if _, hasPassword := u.User.Password(); hasPassword {
			user += ":" + pass
		}
		if user == "" {
			s.Unsupported = "Не задан пароль сервера"
			return s
		}
		settings = object{"address": s.Address, "port": s.Port, "password": user}
	case "socks", "socks5", "http", "https":
		s.Protocol = scheme
		if scheme == "socks5" {
			s.Protocol = "socks"
		}
		if scheme == "https" {
			s.Protocol = "http"
			q.Set("security", "tls")
		}
		ep := object{"address": s.Address, "port": s.Port}
		if user != "" || pass != "" {
			ep["user"], ep["pass"] = user, pass
		}
		settings = ep
		// Avoid mistaking a subscription URL/path for an HTTP proxy.
		if (scheme == "http" || scheme == "https") && (u.Path != "" && u.Path != "/" || u.RawQuery != "") {
			s.Unsupported = "HTTP URL с путём или параметрами может быть подпиской; используйте менеджер подписок"
			return s
		}
	}
	return withStream(s, settings, q)
}

func port(s string) int {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

func endpoint(host string, p int) bool {
	if host == "" || p < 1 || p > 65535 || strings.ContainsAny(host, "/?#@") {
		return false
	}
	for _, r := range host {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return !strings.Contains(host, ":") || net.ParseIP(host) != nil
}

func vmess(raw string) model.Server {
	body := strings.SplitN(raw, "://", 2)[1]
	body, fragment, _ := strings.Cut(body, "#")
	b, ok := unbase64(body)
	if !ok {
		return rejected("vmess", "Некорректная оболочка VMess", raw)
	}
	var m object
	if json.Unmarshal(b, &m) != nil || m == nil {
		return rejected("vmess", "Некорректная конфигурация VMess", raw)
	}
	s := model.Server{Protocol: "vmess", Address: str(m["add"]), Port: port(str(m["port"])), Name: first(str(m["ps"]), fragment)}
	if !endpoint(s.Address, s.Port) || str(m["id"]) == "" {
		s.Unsupported = "Не заданы адрес, порт или идентификатор VMess"
		return s
	}
	aid := 0
	if v := str(m["aid"]); v != "" {
		var err error
		aid, err = strconv.Atoi(v)
		if err != nil || aid != 0 {
			s.Unsupported = "Устаревший VMess alterId не поддерживается"
			return s
		}
	}
	q := url.Values{}
	q.Set("type", first(str(m["net"]), "tcp"))
	q.Set("security", first(str(m["tls"]), "none"))
	for _, k := range []string{"sni", "fp", "alpn", "path", "host", "serviceName", "authority", "mode"} {
		q.Set(k, str(m[k]))
	}
	if q.Get("type") == "grpc" && q.Get("serviceName") == "" {
		q.Set("serviceName", str(m["path"]))
	}
	if header := str(m["type"]); header != "" && header != "none" {
		q.Set("headerType", header)
	}
	for _, key := range []string{"allowInsecure", "insecure"} {
		if v, ok := m[key]; ok {
			b, _ := json.Marshal(v)
			q.Set(key, strings.Trim(string(b), "\\\""))
		}
	}
	settings := object{"address": s.Address, "port": s.Port, "id": str(m["id"]), "security": first(str(m["scy"]), "auto")}
	return withStream(s, settings, q)
}

func shadowsocks(raw string) model.Server {
	body := strings.SplitN(raw, "://", 2)[1]
	// Legacy ss://base64(method:password@host:port)#name.
	if !strings.Contains(strings.SplitN(body, "#", 2)[0], "@") {
		encoded, fragment, hasFragment := strings.Cut(body, "#")
		b, ok := unbase64(encoded)
		if !ok {
			return rejected("shadowsocks", "Некорректная оболочка Shadowsocks", raw)
		}
		credentials, addr, ok := strings.Cut(string(b), "@")
		method, password, hasPassword := strings.Cut(credentials, ":")
		if !ok || !hasPassword {
			return rejected("shadowsocks", "Некорректная конфигурация Shadowsocks", raw)
		}
		body = url.UserPassword(method, password).String() + "@" + addr
		if hasFragment {
			body += "#" + fragment
		}
	}
	u, err := url.Parse("ss://" + body)
	if err != nil || u.User == nil {
		return rejected("shadowsocks", "Некорректная ссылка Shadowsocks", raw)
	}
	method, password := u.User.Username(), ""
	if p, ok := u.User.Password(); ok {
		password = p
	} else if b, ok := unbase64(method); ok {
		method, password, _ = strings.Cut(string(b), ":")
	}
	s := model.Server{Protocol: "shadowsocks", Address: u.Hostname(), Port: port(u.Port()), Name: u.Fragment, Transport: "tcp", Security: "none"}
	ep := object{"address": s.Address, "port": s.Port, "method": method, "password": password}
	s.Outbound = marshal(object{"protocol": s.Protocol, "settings": ep})
	if !endpoint(s.Address, s.Port) || method == "" || password == "" {
		s.Unsupported = "Не заданы адрес, порт, шифр или пароль Shadowsocks"
		return s
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		s.Unsupported = "Некорректные параметры Shadowsocks"
		return s
	}
	if q.Get("plugin") != "" {
		s.Unsupported = "Плагины Shadowsocks не поддерживаются"
	}
	for k, values := range q {
		if k != "remarks" && len(values) != 0 && values[0] != "" {
			s.Unsupported = "Плагины и расширенные параметры Shadowsocks требуют полного JSON-конфига Xray"
		}
	}
	switch method {
	case "aes-128-gcm", "aead_aes_128_gcm", "aes-256-gcm", "aead_aes_256_gcm",
		"chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305",
		"xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
	case "aes-192-gcm", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20":
		return singShadowsocks(s, method, password, q)
	default:
		s.Unsupported = "Этот шифр Shadowsocks не поддерживается"
	}
	return s
}
