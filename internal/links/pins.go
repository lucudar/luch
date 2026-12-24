package links

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"

	"luch/internal/model"
)

// certificatePins is a set of full DER-certificate SHA256 fingerprints, never
// SPKI/public-key pins. Xray26.12.22 accepts the canonical comma-separated hex
// scalar. Normalize aliases before comparing them; order/duplicates are inert.
func certificatePins(value string) (string, bool) {
	if strings.Count(value, ",") >= 256 {
		return "", false
	}
	parts := strings.Split(value, ",")
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		pin, ok := certificatePin(part)
		if !ok {
			return "", false
		}
		raw, err := base64.StdEncoding.DecodeString(pin)
		if err != nil || len(raw) != 32 {
			return "", false
		}
		seen[hex.EncodeToString(raw)] = true
	}
	pins := make([]string, 0, len(seen))
	for pin := range seen {
		pins = append(pins, pin)
	}
	sort.Strings(pins)
	return strings.Join(pins, ","), true
}

func xrayPinMetadata(s model.Server) model.Server {
	var o object
	if json.Unmarshal(s.Outbound, &o) != nil {
		return s
	}
	failAlias := func(key string) model.Server {
		if s.Unsupported == "" {
			s.Unsupported = parameterReason(key, "параметр ссылки внутри JSON Xray не поддерживается; требуется штатное поле ядра")
		}
		return s
	}
	if changed, badKey := nativeXrayPanelAliases(o); badKey != "" {
		return failAlias(badKey)
	} else if changed {
		s.Outbound = marshal(o)
	}
	hasName, hasPin := false, false
	for _, tls := range nativeXrayTLSSettings(o) {
		hasName = hasName || nativeTLSString(tls, "verifyPeerCertByName")
		hasPin = hasPin || nativeTLSString(tls, "pinnedPeerCertSha256")
	}
	// The pinned core accepts a matching leaf before checking its name.
	// An explicit additional name restriction must not silently disappear.
	normalizeTrust := func(out object) (changed, conflict bool) {
		// encoding/json's native struct decoder accepts case variants.
		// Scan every matching TLS container rather than miss a restriction
		// because our intermediate representation is an untyped map.
		for _, t := range nativeXrayTLSSettings(out) {
			name := nativeTLSString(t, "verifyPeerCertByName")
			pin := nativeTLSString(t, "pinnedPeerCertSha256")
			if name && pin {
				return changed, true
			}
			if !name && !pin {
				continue
			}
			for key, value := range t {
				if strings.EqualFold(key, "allowInsecure") && value == true {
					delete(t, key)
					changed = true
				}
			}
		}
		return changed, false
	}
	failNames := func() model.Server {
		if s.Unsupported == "" {
			s.Unsupported = parameterReason("verifyPeerCertByName", "Xray не применяет дополнительную проверку имени после совпадения полного pin сертификата")
		}
		return s
	}
	if changed, conflict := normalizeTrust(o); conflict {
		return failNames()
	} else if changed {
		s.Outbound = marshal(o)
	}
	if hasName {
		s.Security = "tls"
		const note = "Имя сертификата проверяется по verifyPeerCertByName вместе с CA; insecure не отменяет эту проверку"
		found := false
		for _, n := range s.Notes {
			found = found || n == note
		}
		if !found {
			s.Notes = append(s.Notes, note)
		}
	}
	if len(s.FullConfig) > 0 {
		var full object
		if json.Unmarshal(s.FullConfig, &full) == nil {
			changed := false
			if outbounds, ok := full["outbounds"].([]any); ok {
				selected := false
				for _, item := range outbounds {
					out := mapping(item)
					protocol := str(out["protocol"])
					isSelected := !selected && protocol != "freedom" && protocol != "blackhole" && protocol != "dns"
					selected = selected || isSelected
					modified, badKey := nativeXrayPanelAliases(out)
					if badKey != "" {
						return failAlias(badKey)
					}
					changed = changed || modified
					modified, conflict := normalizeTrust(out)
					if conflict {
						return failNames()
					}
					changed = changed || modified
					if isSelected {
						// Parse handles this peer's remaining insecure flag
						// through the existing narrow whole-config fallback.
						continue
					}
					if tag, _ := out["tag"].(string); tag == "" {
						// providerOutbounds drops unused anonymous peers:
						// they cannot be referenced or reach the core.
						continue
					}
					// Check every actual detour before the selected peer's
					// no-pin return. Unconstrained insecure must not be
					// stripped or advertised as executable on pinned Xray.
					for _, tls := range nativeXrayTLSSettings(out) {
						for key, value := range tls {
							if strings.EqualFold(key, "allowInsecure") && value == true && s.Unsupported == "" {
								s.Unsupported = "Полный конфиг содержит TLS без проверки, который нельзя перенести в sing-box"
							}
						}
					}
				}
			}
			if changed {
				s.FullConfig = marshal(full)
			}
		}
	}
	if !hasPin {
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
	return s
}

// Match the native core's case-insensitive JSON decoder, but inspect only
// actual TLS schema containers (never arbitrary payloads or headers).
func nativeXrayTLSSettings(out object) []object {
	var result []object
	for key, value := range out {
		if strings.EqualFold(key, "streamSettings") {
			for key, value := range mapping(value) {
				if strings.EqualFold(key, "tlsSettings") {
					result = append(result, mapping(value))
				}
			}
		}
	}
	return result
}

func nativeTLSString(tls object, field string) bool {
	for key, value := range tls {
		if strings.EqualFold(key, field) && str(value) != "" {
			return true
		}
	}
	return false
}

// URI aliases are not native Xray JSON fields: the core ignores them. Reject
// a nonempty explicit constraint instead of pretending it was enforced.
// Inspect actual schema containers only, never payloads, headers or URLs.
func nativeXrayPanelAliases(out object) (changed bool, badKey string) {
	containers := []object{out}
	for key, value := range out {
		if strings.EqualFold(key, "settings") {
			containers = append(containers, mapping(value))
		}
		if strings.EqualFold(key, "streamSettings") {
			stream := mapping(value)
			containers = append(containers, stream)
			for key, value := range stream {
				if strings.EqualFold(key, "tlsSettings") || strings.EqualFold(key, "realitySettings") {
					containers = append(containers, mapping(value))
				}
			}
		}
	}
	for _, container := range containers {
		keys := make([]string, 0, len(container))
		for key := range container {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			switch strings.ToLower(key) {
			case "pcs", "pinsha256", "pin-sha256", "vcn", "ech", "pqv":
				if value, ok := container[key].(string); !ok || value != "" {
					return changed, key
				}
				delete(container, key)
				changed = true
			}
		}
	}
	return changed, ""
}
