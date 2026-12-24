package links

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"luch/internal/model"
)

const hyQUICFingerprintNote = "Отпечаток TLS из ссылки сохранён, но не применяется к QUIC Hysteria"

var safeParameterName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
var parameterWordBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)

func hysteriaKey(key string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(key))
}

// URI aliases are not native core schema fields. Never leave a full-leaf pin
// in an unknown JSON field that the core might ignore (or treat it as SPKI).
func nativeHysteriaPinMetadata(s model.Server) (model.Server, bool) {
	check := func(raw json.RawMessage) (json.RawMessage, string, bool) {
		var o object
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if decoder.Decode(&o) != nil || o == nil {
			return raw, "", false
		}
		kind := first(str(o["protocol"]), str(o["type"]))
		if kind != "hysteria" && kind != "hysteria2" && kind != "hy" && kind != "hy2" {
			return raw, "", false
		}
		changed := false
		st := mapping(o["streamSettings"])
		for _, container := range []object{o, mapping(o["settings"]), st, mapping(st["tlsSettings"]), mapping(st["hysteriaSettings"]), mapping(o["tls"])} {
			keys := make([]string, 0, len(container))
			for key := range container {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if lower := hysteriaKey(key); lower == "pcs" || lower == "pinsha256" {
					if value, ok := container[key].(string); ok && value == "" {
						delete(container, key)
						changed = true
					} else {
						return raw, key, false
					}
				}
			}
		}
		if changed {
			return marshal(o), "", true
		}
		return raw, "", false
	}
	for _, raw := range []*json.RawMessage{&s.Outbound, &s.SingBox} {
		normalized, key, _ := check(*raw)
		if key != "" {
			s.Unsupported = parameterReason(key, "pin из URI не поддерживается в нативной схеме JSON")
			return s, true
		}
		*raw = normalized
	}
	var full map[string]json.RawMessage
	if json.Unmarshal(s.FullConfig, &full) == nil && full != nil {
		var outbounds []json.RawMessage
		_ = json.Unmarshal(full["outbounds"], &outbounds)
		changed := false
		for i, raw := range outbounds {
			normalized, key, modified := check(raw)
			if key != "" {
				s.Unsupported = parameterReason(key, "pin из URI не поддерживается в нативной схеме JSON")
				return s, true
			}
			outbounds[i] = normalized
			changed = changed || modified
		}
		if changed {
			full["outbounds"] = marshal(outbounds)
			s.FullConfig = marshal(full)
		}
	}
	return s, false
}

// Only explicitly understood no-op/performance options may be discarded.
// In particular pcs is v2rayN's SHA256 of the complete leaf certificate,
// not a public-key pin or harmless presentation metadata.
func normalizeHysteriaParams(q url.Values, hy2 bool) (notes []string, badKey string) {
	keys := make([]string, 0, len(q))
	for key := range q {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	// Resolve aliases before discarding no-op controls. Never choose one SNI
	// or hopping interval silently when the provider supplied two values.
	sni, interval := "", ""
	intervalKeys := []string{}
	sniKeys := []string{}
	disableMask := false
	for _, key := range keys {
		values := q[key]
		for _, value := range values {
			if value == "" {
				continue
			}
			if len(values) != 1 {
				return notes, key
			}
			switch hysteriaKey(key) {
			case "sni", "peer", "servername":
				if sni != "" && !strings.EqualFold(sni, value) {
					return notes, key
				}
				if sni == "" {
					sni = value
				}
				sniKeys = append(sniKeys, key)
			case "hopinterval", "mporthopint":
				normalized := value
				if _, err := strconv.Atoi(normalized); err == nil {
					normalized += "s"
				}
				d, err := time.ParseDuration(normalized)
				if (q.Get("mport") != "" || q.Get("ports") != "") && (err != nil || d < 5*time.Second) {
					return notes, key
				}
				if err == nil {
					normalized = d.String()
				}
				if interval != "" && interval != normalized {
					return notes, key
				}
				interval = normalized
				intervalKeys = append(intervalKeys, key)
			}
		}
	}
	for _, key := range sniKeys {
		q.Del(key)
	}
	if sni != "" {
		q.Set("sni", sni)
	}
	for _, key := range intervalKeys {
		q.Del(key)
		if q.Get("mport") == "" && q.Get("ports") == "" && q.Get("fm") == "" {
			notes = append(notes, parameterReason(key, "настройка производительности не применяется к подключению"))
		}
	}
	if interval != "" && (q.Get("mport") != "" || q.Get("ports") != "" || q.Get("fm") != "") {
		q.Set("hopInterval", interval)
	}
	keys = keys[:0]
	for key := range q {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values := q[key]
		// Empty unknown controls cannot change transport or trust. Leave fm
		// to its JSON validator, which intentionally rejects an empty mask.
		empty := true
		for _, value := range values {
			empty = empty && value == ""
		}
		if empty && key != "fm" {
			q.Del(key)
			continue
		}
		if len(values) != 1 {
			return notes, key
		}
		value := values[0]
		ignore, performance := false, false
		switch hysteriaKey(key) {
		case "type":
			switch value {
			case "hysteria", "hysteria2", "udp", "tcp", "raw":
				ignore = true
			default:
				return notes, key
			}
		case "encryption":
			if value != "none" {
				return notes, key
			}
			ignore = true
		case "obfs":
			ignore = value == "none"
			disableMask = ignore
		case "udp":
			if value != "1" && value != "true" {
				return notes, key
			}
			ignore = true
		case "fastopen":
			if value != "0" && value != "1" && value != "true" && value != "false" {
				return notes, key
			}
			ignore = true
		case "headertype", "quicsecurity":
			if value != "none" {
				return notes, key
			}
			ignore = true
		case "network":
			if value != "udp" && value != "tcp" {
				return notes, key
			}
			ignore = true
		case "enabletls":
			if value != "true" {
				return notes, key
			}
			ignore = true
		case "disablesni", "mux":
			if value != "0" && value != "false" {
				return notes, key
			}
			ignore = true
		case "mode":
			if value != "auto" {
				return notes, key
			}
			ignore = true
		case "fp":
			if decoded, err := hex.DecodeString(value); err == nil && len(decoded) == 32 {
				return notes, key
			}
		case "congestioncontrol", "congestion":
			if value != "bbr" {
				return notes, key
			}
			ignore, performance = true, true
		case "keepalive", "keepaliveinterval", "idle", "idletimeout", "maxidletimeout",
			"connectionreceivewindow", "streamreceivewindow",
			"initialconnectionreceivewindow", "maxconnectionreceivewindow",
			"initialstreamreceivewindow", "maxstreamreceivewindow",
			"recvwindowconn", "recvwindow", "receivewindow", "receiveconnectionwindow",
			"receivestreamwindow", "sendwindow", "connectionwindow", "streamwindow":
			ignore, performance = true, true
		case "hopinterval":
			if q.Get("mport") == "" && q.Get("ports") == "" && q.Get("fm") == "" {
				ignore, performance = true, true
			}
		}
		if ignore {
			q.Del(key)
			if performance {
				notes = append(notes, parameterReason(key, "настройка производительности не применяется к подключению"))
			}
		}
	}
	if disableMask {
		q.Del("obfs-password")
		q.Del("obfsParam")
	}
	canonical := ""
	for _, key := range []string{"pinSHA256", "pin-sha256", "pcs"} {
		if value := q.Get(key); value != "" {
			pin, ok := certificatePin(value)
			// pcs keeps its historical single full-leaf-pin contract.
			// The panel's pinSHA256 field may be a comma-separated list.
			if hy2 {
				// Keep pcs single-valued, but compare aliases using the
				// shared canonical full-certificate hex set.
				if key != "pcs" || ok {
					pin, ok = certificatePins(value)
				}
			}
			if !ok || canonical != "" && canonical != pin || !hy2 && key == "pcs" {
				return notes, key
			}
			canonical = pin
		}
	}
	if canonical != "" {
		q.Set("pinSHA256", canonical)
		q.Del("pin-sha256")
		q.Del("pcs")
	}
	return notes, ""
}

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
		lower := hysteriaKey(key)
		if q.Get(key) == "" {
			q.Del(key)
			continue
		}
		if lower == "ca" || lower == "pcs" || lower == "minpacketsize" || lower == "maxpacketsize" {
			return notes, key
		}
		for _, sensitive := range []string{"tls", "cert", "pin", "verify", "verification", "sni", "obfs", "fingerprint", "sha256", "spki", "publickey", "security", "hash"} {
			if strings.Contains(lower, sensitive) {
				return notes, key
			}
		}
		words := strings.FieldsFunc(strings.ToLower(parameterWordBoundary.ReplaceAllString(key, "${1}_${2}")), func(r rune) bool { return r == '-' || r == '_' })
		for _, word := range words {
			switch word {
			case "sni", "peer", "obfs", "mask", "fm", "port", "ports", "hop", "auth", "password", "security", "insecure", "validation", "key", "host", "mode", "cipher", "token", "secret", "flow", "padding", "bandwidth", "speed", "brutal", "realm", "encryption", "network", "transport", "type", "protocol", "alpn", "fp", "fingerprint", "ech", "vcn", "up", "down", "bbr", "udp", "tcp", "quic", "server", "mux", "multiplex", "mtu", "congestion", "fragment", "heartbeat", "retry", "rtt", "zero", "ack", "fec":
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
