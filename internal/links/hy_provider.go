package links

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const hyQUICFingerprintNote = "Отпечаток TLS из ссылки сохранён, но не применяется к QUIC Hysteria"

var safeParameterName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

func parameterReason(key, reason string) string {
	if !safeParameterName.MatchString(key) {
		key = "неизвестный"
	}
	return "Параметр " + key + ": " + reason
}

// Unrecognised presentation metadata must not hide a usable peer. However,
// transport/security extensions cannot be assumed to be harmless metadata.
func hysteriaMetadata(q url.Values, known map[string]bool) (notes []string, badKey string) {
	keys := make([]string, 0, len(q))
	for key := range q {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if known[key] {
			continue
		}
		lower := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", ""), "_", ""))
		if lower == "ca" {
			return notes, key
		}
		for _, control := range []string{"enable", "disable", "initial", "min", "max", "idle", "keepalive", "receive", "recv", "send", "timeout", "connect", "connection", "stream", "window", "heartbeat", "fragment", "rate", "retry", "rtt", "zero", "ack", "fec", "fast"} {
			if strings.HasPrefix(lower, control) {
				return notes, key
			}
		}
		for _, sensitive := range []string{"tls", "cert", "pin", "sni", "peer", "obfs", "mask", "fm", "port", "hop", "auth", "password", "security", "insecure", "allow", "skip", "verify", "verification", "validation", "key", "host", "mode", "cipher", "token", "secret", "flow", "padding", "bandwidth", "speed", "brutal", "realm", "encryption", "network", "transport", "type", "protocol", "alpn", "fp", "fingerprint", "ech", "vcn", "up", "down", "bbr", "udp", "tcp", "quic", "server", "mux", "multiplex", "mtu", "congestion", "minpacket", "maxpacket"} {
			if strings.HasPrefix(lower, sensitive) {
				return notes, key
			}
		}
		notes = append(notes, parameterReason(key, "метаданные ссылки не применяются к подключению"))
		q.Del(key)
	}
	return notes, ""
}

// Remnawave exports Xray finalmask as fm JSON alongside ordinary obfs fields:
// https://github.com/remnawave/backend/blob/6853666801d6d1925b6aec55824106100485777a/src/modules/subscription-template/generators/xray.generator.service.ts#L174-L212
// Translate only the same HY2 subset already understood by our URI builder.
// Never pass arbitrary masks/options to the core or silently prefer one of two
// disagreeing representations. The normal builder validates ranges/rates too.
func expandHY2FinalMask(q url.Values) (bbr, ok bool) {
	for _, values := range q {
		if len(values) != 1 {
			return false, false
		}
	}
	values, present := q["fm"]
	if !present {
		return false, true
	}
	if len(values) != 1 {
		return false, false
	}
	var fm object
	if json.Unmarshal([]byte(values[0]), &fm) != nil || fm == nil || extraKeys(fm, "udp", "quicParams") {
		return false, false
	}
	put := func(value string, keys ...string) bool {
		for _, key := range keys {
			if old := q.Get(key); old != "" && old != value {
				return false
			}
		}
		q.Set(keys[0], value)
		return true
	}
	if v, exists := fm["udp"]; exists {
		masks, valid := v.([]any)
		if !valid || len(masks) > 2 {
			return false, false
		}
		seen := map[string]bool{}
		for i, item := range masks {
			mask := mapping(item)
			kind, valid := mask["type"].(string)
			settings, settingsOK := mask["settings"].(map[string]any)
			if !valid || !settingsOK || seen[kind] || extraKeys(mask, "type", "settings") {
				return false, false
			}
			seen[kind] = true
			switch kind {
			case "salamander":
				password, valid := settings["password"].(string)
				// Our validated order is Salamander, then hopping. Do not
				// silently reorder a provider's arbitrary mask pipeline.
				if !valid || password == "" || i != 0 || extraKeys(settings, "password") ||
					!put("salamander", "obfs") || !put(password, "obfs-password") {
					return false, false
				}
			case "udphop":
				ports, valid := settings["remotePorts"].(string)
				if !valid || extraKeys(settings, "mode", "remotePorts", "interval") || settings["mode"] != "intervalRemote" {
					return false, false
				}
				normalized, valid := hoppingPorts(ports)
				if !valid {
					return false, false
				}
				for _, key := range []string{"mport", "ports"} {
					if old := q.Get(key); old != "" {
						other, valid := hoppingPorts(old)
						if !valid || strings.Join(other, ",") != strings.Join(normalized, ",") {
							return false, false
						}
					}
				}
				q.Set("mport", ports)
				if interval, exists := settings["interval"]; exists {
					n, valid := interval.(float64)
					if !valid || n != float64(int(n)) || n < 5 || n > 86400 {
						return false, false
					}
					for _, key := range []string{"hopInterval", "hop-interval"} {
						if old := q.Get(key); old != "" {
							if _, err := strconv.Atoi(old); err == nil {
								old += "s"
							}
							if d, err := time.ParseDuration(old); err != nil || d != time.Duration(n)*time.Second {
								return false, false
							}
						}
					}
					q.Set("hopInterval", strconv.Itoa(int(n)))
					q.Del("hop-interval")
				}
			default:
				return false, false
			}
		}
	}
	if v, exists := fm["quicParams"]; exists {
		qp, valid := v.(map[string]any)
		if !valid || extraKeys(qp, "congestion", "brutalUp", "brutalDown") {
			return false, false
		}
		switch qp["congestion"] {
		case "bbr":
			if len(qp) != 1 {
				return false, false
			}
			for _, key := range []string{"up", "upmbps", "up_mbps", "down", "downmbps", "down_mbps"} {
				if v := q.Get(key); v != "" && v != "0" {
					return false, false
				}
			}
			bbr = true
		case "brutal":
			for _, direction := range []struct{ field, key string }{{"brutalUp", "up"}, {"brutalDown", "down"}} {
				if value, exists := qp[direction.field]; exists {
					speed, valid := value.(string)
					if !valid || !strings.HasSuffix(speed, "mbps") {
						return false, false
					}
					speed = strings.TrimSuffix(speed, "mbps")
					n, err := strconv.Atoi(speed)
					if err != nil || n <= 0 || !put(speed, direction.key, direction.key+"mbps", direction.key+"_mbps") {
						return false, false
					}
				}
			}
			if len(qp) == 1 {
				return false, false
			}
		default:
			return false, false
		}
	}
	delete(q, "fm")
	return bbr, true
}
