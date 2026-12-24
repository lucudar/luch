package subs

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"luch/internal/model"
)

var rejectionParameter = regexp.MustCompile(`^Параметр ([A-Za-z][A-Za-z0-9_-]{0,31}|неизвестный): `)

// Summary describes one refresh without including provider-controlled labels,
// addresses, links or configuration. Rejected rows are counted, not discarded.
// A rejection category is deliberately less detailed than Server.Unsupported:
// even a corrupted stored row must not turn this diagnostic into a secret leak.
func Summary(servers []model.Server) string {
	type count struct {
		ready   int
		reasons map[string]int
	}
	byProtocol := map[string]*count{}
	for _, server := range servers {
		protocol := logProtocol(server.Protocol)
		c := byProtocol[protocol]
		if c == nil {
			c = &count{reasons: map[string]int{}}
			byProtocol[protocol] = c
		}
		if server.Unsupported == "" {
			c.ready++
		} else {
			reason := rejectionCategory(server.Unsupported)
			if match := rejectionParameter.FindStringSubmatch(server.Unsupported); match != nil {
				reason += " [параметр " + match[1] + "]"
			}
			c.reasons[reason]++
		}
	}
	var parts []string
	for _, protocol := range sortedKeys(byProtocol) {
		c := byProtocol[protocol]
		total := c.ready
		var rejected []string
		for _, reason := range sortedKeys(c.reasons) {
			n := c.reasons[reason]
			total += n
			rejected = append(rejected, fmt.Sprintf("%s=%d", reason, n))
		}
		part := fmt.Sprintf("%s=%d (доступно=%d", protocol, total, c.ready)
		if len(rejected) > 0 {
			part += "; отклонено: " + strings.Join(rejected, ", ")
		}
		parts = append(parts, part+")")
	}
	result := fmt.Sprintf("Получено серверов: %d", len(servers))
	if len(parts) != 0 {
		result += "; " + strings.Join(parts, "; ")
	}
	return result
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func logProtocol(protocol string) string {
	switch strings.ToLower(protocol) {
	case "hysteria", "hysteria1":
		return "hysteria1"
	case "hy2", "hysteria2":
		return "hysteria2"
	case "ss", "shadowsocks":
		return "shadowsocks"
	case "vless", "vmess", "trojan", "tuic", "anytls", "naive",
		"wireguard", "ssh", "socks", "http", "shadowtls":
		return strings.ToLower(protocol)
	default:
		return "other"
	}
}

func rejectionCategory(reason string) string {
	r := strings.ToLower(reason)
	has := func(parts ...string) bool {
		for _, part := range parts {
			if strings.Contains(r, part) {
				return true
			}
		}
		return false
	}
	switch {
	case has("зашифрованная ссылка"):
		return "зашифрованный импорт"
	case has("pin", "сертификат", "tls", "reality", "ключа хоста", "проверки", "безопасност"):
		return "TLS/сертификат/проверка сервера"
	case has("диапазон", "список портов", "адрес", "порт"):
		return "адрес/порт/диапазон"
	case has("пароль", "uuid", "идентификатор", "пользовател", "токен"):
		return "аутентификация"
	case has("цепоч", "зависимост", "файл", "системные", "detour"):
		return "цепочка/внешние зависимости"
	case has("naive", "этой сборке"):
		return "нет поддержки в сборке"
	case has("транспорт", "шифр", "flow", "alterid", "плагин"):
		return "транспорт/шифрование"
	case has("протокол", "верси", "тип sing-box"):
		return "протокол/версия"
	case has("параметр", "некоррект", "оболоч", "json", "конфиг", "outbound", "исходящ"):
		return "формат/параметры конфигурации"
	default:
		return "неподдерживаемая конфигурация"
	}
}
