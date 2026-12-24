package routing

import (
	"errors"
	"net/netip"
	"strings"
	"unicode"

	"golang.org/x/net/idna"

	"luch/internal/model"
)

// SiteRules compiles the person's ordered overrides. The caller inserts these
// before every provider-profile rule. A domain matches itself and subdomains;
// IPs and CIDRs are exact network selectors, never regular expressions.
// Invalid values fail closed rather than quietly disappearing from settings.
func SiteRules(input []model.SiteRule) ([]any, error) {
	if len(input) > 10000 {
		return nil, errors.New("слишком много правил сайтов")
	}
	rules := make([]any, 0, len(input))
	for _, setting := range input {
		tag := map[string]string{"proxy": ProxyTag, "direct": DirectTag, "block": BlockTag}[setting.Action]
		if tag == "" {
			return nil, errors.New("неверное действие правила сайта")
		}
		value := strings.TrimSpace(setting.Value)
		if value == "" || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return nil, errors.New("пустое или неверное правило сайта")
		}
		rule := map[string]any{"type": "field", "outboundTag": tag}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			if prefix.Addr().Zone() != "" {
				return nil, errors.New("зона сетевого интерфейса недопустима в правиле сайта")
			}
			rule["ip"] = []string{prefix.Masked().String()}
		} else if ip, err := netip.ParseAddr(value); err == nil {
			if ip.Zone() != "" {
				return nil, errors.New("зона сетевого интерфейса недопустима в правиле сайта")
			}
			rule["ip"] = []string{ip.Unmap().String()}
		} else {
			value = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(value, "*."), "."), ".")
			if value == "" || strings.ContainsAny(value, ":/?#@\\* \t") {
				return nil, errors.New("в правиле сайта нужен домен, IP-адрес или CIDR, без пути и порта")
			}
			ascii, err := idna.Lookup.ToASCII(strings.ToLower(value))
			if err != nil || len(ascii) > 253 || ascii == "" {
				return nil, errors.New("неверный домен в правиле сайта")
			}
			for _, label := range strings.Split(ascii, ".") {
				if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
					return nil, errors.New("неверный домен в правиле сайта")
				}
				for _, c := range label {
					if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
						return nil, errors.New("неверный домен в правиле сайта")
					}
				}
			}
			// A numeric-looking invalid IP must not be accepted as a domain.
			if strings.Trim(ascii, "0123456789.") == "" {
				return nil, errors.New("неверный IP-адрес в правиле сайта")
			}
			rule["domain"] = []string{"domain:" + ascii}
		}
		rules = append(rules, rule)
	}
	return rules, nil
}
