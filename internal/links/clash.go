package links

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"
	"luch/internal/model"
)

func parseClash(text string) ([]model.Server, error) {
	var doc struct {
		Proxies []object `yaml:"proxies"`
	}
	decoder := yaml.NewDecoder(strings.NewReader(text))
	if decoder.Decode(&doc) != nil {
		return nil, errors.New("Некорректный YAML подписки")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return nil, errors.New("Поддерживается один YAML-документ")
	}
	if len(doc.Proxies) > maxServers {
		return nil, errors.New("Слишком много серверов в подписке")
	}
	out := make([]model.Server, 0, len(doc.Proxies))
	for _, p := range doc.Proxies {
		out = append(out, clashProxy(p))
	}
	return out, nil
}

func clashProxy(p object) model.Server {
	protocol := strings.ToLower(str(p["type"]))
	switch protocol {
	case "hysteria", "hy", "hysteria2", "hy2", "tuic", "anytls", "shadowtls", "ssh":
		return singClash(p)
	}
	q := url.Values{}
	q.Set("type", first(str(p["network"]), "tcp"))
	q.Set("sni", first(str(p["servername"]), str(p["sni"])))
	q.Set("fp", str(p["client-fingerprint"]))
	if v, ok := p["skip-cert-verify"]; ok {
		q.Set("allowInsecure", fmt.Sprint(v))
	}
	if tls, ok := p["tls"].(bool); ok && tls {
		q.Set("security", "tls")
	}
	if alpn, ok := p["alpn"].([]any); ok {
		var list []string
		for _, a := range alpn {
			list = append(list, str(a))
		}
		q.Set("alpn", strings.Join(list, ","))
	}
	if r := mapping(p["reality-opts"]); len(r) != 0 {
		q.Set("security", "reality")
		q.Set("pbk", str(r["public-key"]))
		q.Set("sid", str(r["short-id"]))
	}
	unsupported := ""
	for key, val := range p {
		switch key {
		case "name", "type", "server", "port", "uuid", "password", "username", "cipher", "alterId",
			"network", "tls", "servername", "sni", "client-fingerprint", "skip-cert-verify", "alpn",
			"reality-opts", "ws-opts", "grpc-opts", "xhttp-opts", "flow", "udp", "tfo",
			"auth", "auth-str", "obfs", "obfs-password":
		default:
			if val != nil {
				unsupported = "Расширенные параметры Clash требуют полного JSON-конфига Xray"
			}
		}
	}
	ws := mapping(p["ws-opts"])
	if len(ws) > 0 {
		q.Set("path", str(ws["path"]))
		headers := mapping(ws["headers"])
		q.Set("host", first(str(headers["Host"]), str(headers["host"])))
		for key := range headers {
			if !strings.EqualFold(key, "Host") {
				unsupported = "Дополнительные WebSocket-заголовки Clash не поддерживаются"
			}
		}
		for key := range ws {
			if key != "path" && key != "headers" {
				unsupported = "Расширенные WebSocket-параметры Clash не поддерживаются"
			}
		}
	}
	grpc := mapping(p["grpc-opts"])
	if len(grpc) > 0 {
		q.Set("serviceName", str(grpc["grpc-service-name"]))
	}
	xhttp := mapping(p["xhttp-opts"])
	if len(xhttp) > 0 {
		q.Set("path", str(xhttp["path"]))
		q.Set("host", str(xhttp["host"]))
		q.Set("mode", str(xhttp["mode"]))
		if extra, ok := xhttp["extra"]; ok {
			q.Set("extra", string(marshal(extra)))
		}
	}
	q.Set("flow", str(p["flow"]))
	s := model.Server{Name: str(p["name"]), Protocol: protocol, Address: str(p["server"]), Port: port(str(p["port"]))}
	usr := object{"id": str(p["uuid"])}
	var settings object
	switch protocol {
	case "vless", "vmess":
		if str(p["uuid"]) == "" {
			unsupported = "Не задан идентификатор пользователя"
		}
		if protocol == "vless" {
			usr["encryption"] = "none"
			if q.Get("flow") != "" {
				usr["flow"] = q.Get("flow")
			}
		} else {
			usr["security"] = first(str(p["cipher"]), "auto")
			if v := str(p["alterId"]); v != "" && v != "0" {
				unsupported = "Устаревший VMess alterId не поддерживается"
			}
		}
		usr["address"], usr["port"] = s.Address, s.Port
		settings = usr
	case "trojan":
		if str(p["password"]) == "" {
			unsupported = "Не задан пароль сервера"
		}
		settings = object{"address": s.Address, "port": s.Port, "password": str(p["password"])}
	case "ss":
		link := &url.URL{Scheme: "ss", Host: fmt.Sprintf("%s:%d", bracket(s.Address), s.Port), User: url.UserPassword(str(p["cipher"]), str(p["password"]))}
		s = shadowsocks(link.String())
		s.Name = str(p["name"])
	case "socks5", "socks", "http":
		s.Protocol = protocol
		if protocol == "socks5" {
			s.Protocol = "socks"
		}
		ep := object{"address": s.Address, "port": s.Port}
		if str(p["username"]) != "" || str(p["password"]) != "" {
			ep["user"], ep["pass"] = str(p["username"]), str(p["password"])
		}
		settings = ep
	case "hysteria2", "hy2":
		auth := first(str(p["password"]), str(p["auth"]), str(p["auth-str"]))
		link := &url.URL{Scheme: "hy2", Host: fmt.Sprintf("%s:%d", bracket(s.Address), s.Port), User: url.User(auth)}
		hyq := url.Values{
			"sni": []string{q.Get("sni")}, "insecure": []string{q.Get("allowInsecure")},
			"obfs": []string{str(p["obfs"])}, "obfs-password": []string{str(p["obfs-password"])},
		}
		if q.Get("fp") != "" || q.Get("alpn") != "" && q.Get("alpn") != "h3" {
			unsupported = "Расширенные TLS-параметры Hysteria2 требуют полного JSON-конфига Xray"
		}
		link.RawQuery = hyq.Encode()
		s = share(link.String())
		s.Name = str(p["name"])
	default:
		s.Unsupported = "Протокол Clash не поддерживается"
	}
	if settings != nil {
		s = withStream(s, settings, q)
	}
	if !endpoint(s.Address, s.Port) {
		s.Unsupported = "Некорректный адрес или порт сервера Clash"
	}
	if unsupported != "" {
		s.Unsupported = unsupported
	}
	return s
}

func mapping(v any) object {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	if m, ok := v.(map[any]any); ok {
		out := object{}
		for k, v := range m {
			if k, ok := k.(string); ok {
				out[k] = v
			}
		}
		return out
	}
	return nil
}

func bracket(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}
