package links

import (
	"encoding/json"

	"luch/internal/model"
)

func xrayPinMetadata(s model.Server) model.Server {
	var o object
	if json.Unmarshal(s.Outbound, &o) != nil {
		return s
	}
	tls := mapping(mapping(o["streamSettings"])["tlsSettings"])
	if str(tls["pinnedPeerCertSha256"]) == "" {
		return s
	}
	s.Security = "tls-pin"
	const note = "Сертификат проверяется по pin из ссылки вместо обычной проверки цепочки и имени TLS"
	found := false
	for _, n := range s.Notes {
		found = found || n == note
	}
	if !found {
		s.Notes = append(s.Notes, note)
	}
	// A provider's allowInsecure cannot override an explicit pin. The pinned
	// core removed that obsolete switch; the full-certificate pin stays intact.
	if tls["allowInsecure"] == true {
		delete(tls, "allowInsecure")
		s.Outbound = marshal(o)
	}
	if len(s.FullConfig) > 0 {
		var full object
		if json.Unmarshal(s.FullConfig, &full) == nil {
			changed := false
			if outbounds, ok := full["outbounds"].([]any); ok {
				for _, item := range outbounds {
					tls := mapping(mapping(mapping(item)["streamSettings"])["tlsSettings"])
					if tls["allowInsecure"] == true {
						if str(tls["pinnedPeerCertSha256"]) == "" {
							s.Unsupported = "Полный конфиг содержит TLS без проверки, который нельзя перенести в sing-box"
						} else {
							delete(tls, "allowInsecure")
							changed = true
						}
					}
				}
			}
			if changed {
				s.FullConfig = marshal(full)
			}
		}
	}
	return s
}
