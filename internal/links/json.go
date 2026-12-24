package links

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"luch/internal/model"
)

func parseJSON(data []byte) ([]model.Server, error) {
	if !json.Valid(data) {
		return nil, errors.New("Некорректный JSON подписки")
	}
	var records []json.RawMessage
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		if json.Unmarshal(data, &records) != nil {
			return nil, errors.New("Некорректный список конфигураций")
		}
	} else {
		records = []json.RawMessage{data}
	}
	if len(records) > maxServers {
		return nil, errors.New("Слишком много серверов в подписке")
	}
	out := make([]model.Server, 0, len(records))
	for _, raw := range records {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) != nil || m == nil {
			out = append(out, rejected("unknown", "Элемент JSON не является конфигурацией Xray", string(raw)))
			continue
		}
		if _, sing := m["type"]; sing {
			out = append(out, singOutbound(raw))
			continue
		}
		if _, clash := m["proxies"]; clash {
			items, err := parseClash(string(raw))
			if err != nil {
				return nil, err
			}
			out = append(out, items...)
			continue
		}
		if encoded, full := m["outbounds"]; full {
			var candidates []json.RawMessage
			if json.Unmarshal(encoded, &candidates) == nil && isSingConfig(m, candidates) {
				before := len(out)
				for _, candidate := range candidates {
					s := singOutbound(candidate)
					if s.Protocol == "direct" || s.Protocol == "block" || s.Protocol == "dns" {
						continue
					}
					out = append(out, s)
				}
				if len(out) == before {
					out = append(out, rejected("singbox", "В конфиге sing-box нет прокси-сервера", string(raw)))
				}
				continue
			}
			s := model.Server{FullConfig: append(json.RawMessage(nil), raw...)}
			var outbounds []json.RawMessage
			if json.Unmarshal(encoded, &outbounds) != nil || len(outbounds) == 0 {
				s.Unsupported = "В полном конфиге нет списка исходящих подключений"
			} else {
				var selected bool
				for _, outbound := range outbounds {
					p := outboundInfo(outbound)
					if p.Protocol == "freedom" || p.Protocol == "blackhole" || p.Protocol == "dns" {
						continue
					}
					if !selected {
						s.Protocol, s.Transport, s.Security = p.Protocol, p.Transport, p.Security
						s.Address, s.Port, s.Outbound = p.Address, p.Port, p.Outbound
						selected = true
					}
					if p.Unsupported != "" {
						s.Unsupported = "Полный конфиг содержит неподдерживаемое исходящее подключение"
					}
				}
				if !selected {
					s.Unsupported = "Полный конфиг не содержит прокси-сервера"
				}
			}
			s.Name = jsonName(m)
			out = append(out, s)
		} else if _, hasProtocol := m["protocol"]; hasProtocol {
			s := outboundInfo(raw)
			s.Name = jsonName(m)
			if s.Protocol == "freedom" || s.Protocol == "blackhole" || s.Protocol == "dns" {
				s.Unsupported = "Служебный outbound не является прокси-сервером"
			}
			out = append(out, s)
		} else if isSingConfig(m, nil) {
			out = append(out, rejected("singbox", "Конфиг sing-box не содержит импортируемых outbound", string(raw)))
		} else {
			s := rejected("unknown", "JSON не является полным конфигом или outbound Xray", string(raw))
			s.FullConfig = append(json.RawMessage(nil), raw...)
			out = append(out, s)
		}
	}
	return out, nil
}

func jsonName(m map[string]json.RawMessage) string {
	for _, k := range []string{"remarks", "ps", "name", "tag"} {
		var s string
		if json.Unmarshal(m[k], &s) == nil && s != "" {
			return s
		}
	}
	return ""
}

func outboundInfo(raw json.RawMessage) model.Server {
	s := model.Server{Outbound: append(json.RawMessage(nil), raw...)}
	var out struct {
		Protocol string `json:"protocol"`
		Settings struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
			Version int    `json:"version"`
			Vnext   []struct {
				Address string            `json:"address"`
				Port    int               `json:"port"`
				Users   []json.RawMessage `json:"users"`
			} `json:"vnext"`
			Servers []struct {
				Address string            `json:"address"`
				Port    int               `json:"port"`
				Users   []json.RawMessage `json:"users"`
			} `json:"servers"`
		} `json:"settings"`
		StreamSettings struct {
			Network  string `json:"network"`
			Security string `json:"security"`
		} `json:"streamSettings"`
	}
	if json.Unmarshal(raw, &out) != nil {
		s.Protocol, s.Unsupported = "unknown", "Некорректное исходящее подключение Xray"
		return s
	}
	s.Protocol = strings.ToLower(out.Protocol)
	s.Transport = first(out.StreamSettings.Network, "tcp")
	s.Security = first(out.StreamSettings.Security, "none")
	switch s.Protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria":
	case "freedom", "blackhole", "dns":
		return s
	default:
		s.Unsupported = "Протокол исходящего подключения не поддерживается"
	}
	if len(out.Settings.Vnext) > 0 {
		s.Address, s.Port = out.Settings.Vnext[0].Address, out.Settings.Vnext[0].Port
		if len(out.Settings.Vnext) > 1 || len(out.Settings.Vnext[0].Users) > 1 {
			s.Unsupported = "Несколько адресов или пользователей legacy outbound не поддерживаются"
		}
	} else if len(out.Settings.Servers) > 0 {
		s.Address, s.Port = out.Settings.Servers[0].Address, out.Settings.Servers[0].Port
		if len(out.Settings.Servers) > 1 || len(out.Settings.Servers[0].Users) > 1 {
			s.Unsupported = "Несколько адресов или пользователей legacy outbound не поддерживаются"
		}
	} else {
		s.Address, s.Port = out.Settings.Address, out.Settings.Port
	}
	if s.Protocol == "hysteria" {
		s.Protocol = "hysteria2"
		if out.Settings.Version != 2 {
			s.Unsupported = "Поддерживается только Hysteria версии 2"
		}
	}
	if !endpoint(s.Address, s.Port) {
		s.Unsupported = "В исходящем подключении не заданы адрес и порт"
	}
	switch s.Transport {
	case "tcp", "raw", "ws", "httpupgrade", "grpc", "xhttp", "splithttp", "hysteria":
	default:
		s.Unsupported = "Транспорт исходящего подключения не поддерживается"
	}
	switch s.Security {
	case "none", "tls", "reality":
	default:
		s.Unsupported = "Режим безопасности исходящего подключения не поддерживается"
	}
	return s
}

// A sing-box envelope is only a container of outbound candidates. Its inbounds,
// DNS, route, experimental and endpoints sections never cross this seam.
func isSingConfig(m map[string]json.RawMessage, outbounds []json.RawMessage) bool {
	for _, raw := range outbounds {
		var outbound map[string]json.RawMessage
		if json.Unmarshal(raw, &outbound) == nil && outbound["type"] != nil {
			return true
		}
	}
	return m["route"] != nil || m["endpoints"] != nil
}
