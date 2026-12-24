package links

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"luch/internal/model"
)

// 3x-ui also emits its Xray-shaped Hysteria outbound with version 1.
// The pinned Xray supports only HY2. Translate just an independent, simple
// HY1 peer to the existing trial adapter; never run the provider's full config.
func nativeHY1(s model.Server) model.Server {
	var x object
	if json.Unmarshal(s.Outbound, &x) != nil || x["protocol"] != "hysteria" {
		return s
	}
	ep := mapping(x["settings"])
	if ep["version"] != float64(1) {
		return s
	}
	reject := func() model.Server {
		s.Protocol = "hysteria"
		s.Unsupported = "Параметры Hysteria 1 из Xray JSON нельзя без потерь перенести в sing-box"
		return s
	}
	if extraKeys(x, "protocol", "tag", "settings", "streamSettings") ||
		extraKeys(ep, "version", "address", "port") ||
		len(s.FullConfig) > 0 && !singleXrayProxy(s.FullConfig) {
		return reject()
	}
	st := mapping(x["streamSettings"])
	h := mapping(st["hysteriaSettings"])
	if extraKeys(st, "network", "security", "tlsSettings", "hysteriaSettings") ||
		st["network"] != "hysteria" || st["security"] != "tls" ||
		h["version"] != float64(1) || extraKeys(h, "version", "auth") {
		return reject()
	}
	auth, authOK := h["auth"].(string)
	tls, tlsOK := st["tlsSettings"].(map[string]any)
	if !authOK || !tlsOK || extraKeys(tls, "serverName", "allowInsecure", "alpn", "fingerprint") {
		// In particular, a full-certificate pin is not an SPKI pin and
		// cannot be discarded or reinterpreted for the HY1 adapter.
		return reject()
	}
	q := url.Values{"security": {"tls"}}
	for _, pair := range [][2]string{{"serverName", "sni"}, {"fingerprint", "fp"}} {
		if value, exists := tls[pair[0]]; exists {
			v, ok := value.(string)
			if !ok {
				return reject()
			}
			q.Set(pair[1], v)
		}
	}
	if value, exists := tls["allowInsecure"]; exists {
		v, ok := value.(bool)
		if !ok {
			return reject()
		}
		q.Set("insecure", strconv.FormatBool(v))
	}
	if value, exists := tls["alpn"]; exists {
		list, ok := value.([]any)
		if !ok {
			return reject()
		}
		var alpn []string
		for _, value := range list {
			v, ok := value.(string)
			if !ok || v == "" || strings.Contains(v, ",") {
				return reject()
			}
			alpn = append(alpn, v)
		}
		q.Set("alpn", strings.Join(alpn, ","))
	}
	u := url.URL{Scheme: "hysteria", Host: bracket(s.Address) + ":" + strconv.Itoa(s.Port), User: url.User(auth), RawQuery: q.Encode()}
	converted := singURI(u.String())
	if converted.Unsupported != "" {
		return reject()
	}
	converted.Name = s.Name
	if len(s.FullConfig) > 0 {
		converted.Notes = append(converted.Notes, "Из полного конфига импортирован только сервер; DNS, маршруты и входящие подключения не импортируются")
	}
	return converted
}
