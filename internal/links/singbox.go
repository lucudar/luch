package links

// Independently implemented from the public sing-box schema documentation.
// No sing-box implementation is linked or copied into the application.
import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"luch/internal/model"
)

func singURI(raw string) model.Server {
	u, err := url.Parse(raw)
	if err != nil {
		return rejected("unknown", "Некорректная ссылка сервера", raw)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return rejected(u.Scheme, "Некорректные параметры ссылки сервера", raw)
	}
	kind := strings.ToLower(u.Scheme)
	switch kind {
	case "hy":
		kind = "hysteria"
	case "hy2":
		kind = "hysteria2"
	}
	var parameterNotes []string
	if kind == "hysteria" || kind == "hysteria2" {
		var badKey string
		parameterNotes, badKey = normalizeHysteriaParams(q, kind == "hysteria2")
		if badKey != "" {
			return rejected(kind, parameterReason(badKey, "некорректные, конфликтующие или неподдерживаемые параметры"), raw)
		}
	}
	p := port(u.Port())
	if p == 0 && u.Port() == "" {
		p = 443
		if kind == "ssh" {
			p = 22
		}
	}
	s := model.Server{Core: "singbox", Protocol: kind, Name: u.Fragment, Address: u.Hostname(), Port: p}
	s.Notes = parameterNotes
	o := object{"type": kind, "server": s.Address, "server_port": p}
	fail := func(keys ...string) {
		s.Unsupported = "Некорректные или неподдерживаемые параметры ссылки sing-box"
		if len(keys) > 0 {
			s.Unsupported = parameterReason(keys[0], "некорректное или неподдерживаемое значение sing-box")
		}
	}
	allowed := map[string]bool{}
	allow := func(keys ...string) {
		for _, k := range keys {
			allowed[k] = true
		}
	}
	allow("sni", "peer", "serverName", "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify", "alpn", "pinSHA256", "pin-sha256", "remarks")
	tls := object{"enabled": true, "server_name": first(q.Get("sni"), q.Get("peer"), q.Get("serverName"), s.Address)}
	for _, k := range []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"} {
		if v := q.Get(k); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				fail(k)
			} else if b {
				tls["insecure"] = true
			}
		}
	}
	if v := q.Get("alpn"); v != "" {
		tls["alpn"] = strings.Split(v, ",")
	}
	if v := first(q.Get("pinSHA256"), q.Get("pin-sha256")); v != "" {
		if pin, ok := certificatePin(v); ok {
			_ = pin
			s.Unsupported = parameterReason("pinSHA256", "полный pin сертификата не поддерживается этой версией sing-box")
		} else {
			fail("pinSHA256")
		}
	}
	o["tls"] = tls
	s.Security = "tls"
	if tls["insecure"] == true {
		s.Security = "tls-insecure"
		s.Notes = append(s.Notes, "Проверка сертификата отключена в ссылке: сервер могут подменить")
	}
	auth, user, password := "", "", ""
	hasPassword := false
	if u.User != nil {
		user = u.User.Username()
		password, hasPassword = u.User.Password()
		auth = user
		if hasPassword {
			auth += ":" + password
		}
	}
	duration := func(query, field string, milliseconds bool) {
		if v := q.Get(query); v != "" {
			if milliseconds {
				if n, err := strconv.ParseUint(v, 10, 32); err == nil {
					v = strconv.FormatUint(n, 10) + "ms"
				}
			} else if _, err := strconv.ParseFloat(v, 64); err == nil {
				v += "s"
			}
			if d, err := time.ParseDuration(v); err != nil || d <= 0 {
				fail(query)
			} else {
				o[field] = v
			}
		}
	}
	bandwidth := func(keys []string, field string) {
		for _, k := range keys {
			if v := q.Get(k); v != "" {
				v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(v, "Mbps"), "mbps"))
				n, err := strconv.Atoi(v)
				if err != nil || n < 0 || n > 1000000 {
					fail(k)
				} else if n > 0 {
					o[field] = n
				}
				return
			}
		}
	}
	switch kind {
	case "hysteria", "hysteria2":
		s.Transport = "quic"
		allow("security", "fp")
		if v := q.Get("security"); v != "" && v != "tls" {
			fail("security")
		}
		if v := q.Get("fp"); v != "" {
			// QUIC does not use the TCP uTLS fingerprint. Preserve the
			// provider's metadata, explicitly disabled, and disclose that.
			tls["utls"] = object{"enabled": false, "fingerprint": v}
			s.Notes = append(s.Notes, hyQUICFingerprintNote)
		}
		allow("auth", "auth-str", "obfs", "obfs-password", "obfsParam", "mport", "ports", "hopInterval", "hop-interval", "up", "down", "upmbps", "downmbps", "up_mbps", "down_mbps", "protocol", "bbr_profile")
		if v := q.Get("protocol"); v != "" && v != "udp" {
			fail("protocol")
		}
		if kind == "hysteria" {
			if v := q.Get("auth"); v != "" {
				auth = v
			}
			auth = first(q.Get("auth-str"), auth)
			o["auth_str"] = auth
			if v := first(q.Get("obfsParam"), q.Get("obfs-password")); v != "" {
				if method := q.Get("obfs"); method != "" && method != "xplus" {
					fail("obfs")
				}
				o["obfs"] = v
			} else if v := q.Get("obfs"); v != "" {
				// URI obfs=xplus requires the password separately; arbitrary
				// obfs strings are ambiguous and are not silently reinterpreted.
				fail("obfs")
			}
		} else {
			o["password"] = auth
			if method := q.Get("obfs"); method != "" {
				if (method != "salamander" && method != "gecko") || q.Get("obfs-password") == "" {
					fail("obfs")
				} else {
					o["obfs"] = object{"type": method, "password": q.Get("obfs-password")}
				}
			} else if q.Get("obfs-password") != "" || q.Get("obfsParam") != "" {
				fail("obfs-password")
			}
			if q.Get("auth") != "" || q.Get("auth-str") != "" {
				fail("auth")
			}
		}
		if v := q.Get("bbr_profile"); v != "" {
			if kind != "hysteria2" || v != "conservative" && v != "standard" && v != "aggressive" {
				fail("bbr_profile")
			} else {
				o["bbr_profile"] = v
			}
		}
		if auth == "" && kind == "hysteria2" {
			fail()
		}
		bandwidth([]string{"up", "upmbps", "up_mbps"}, "up_mbps")
		bandwidth([]string{"down", "downmbps", "down_mbps"}, "down_mbps")
		// HY1's protocol requires client bandwidth, unlike HY2's BBR mode.
		// Missing directions use the agreed visible compatibility fallback.
		if kind == "hysteria" && (o["up_mbps"] == nil || o["down_mbps"] == nil) {
			if o["up_mbps"] == nil {
				o["up_mbps"] = 20
			}
			if o["down_mbps"] == nil {
				o["down_mbps"] = 50
			}
			s.Notes = append(s.Notes, "Hysteria 1: если скорость не задана в настройках, запасные 20 Мбит/с вверх и 50 Мбит/с вниз для отсутствующих значений подписки")
		}
		if q.Get("mport") != "" && q.Get("ports") != "" && q.Get("mport") != q.Get("ports") {
			fail("mport")
		}
		if q.Get("hopInterval") != "" && q.Get("hop-interval") != "" && q.Get("hopInterval") != q.Get("hop-interval") {
			fail("hopInterval")
		}
		if v := first(q.Get("mport"), q.Get("ports")); v != "" {
			if ports, ok := hoppingPorts(v); ok {
				delete(o, "server_port")
				o["server_ports"] = ports
			} else {
				fail("mport")
			}
		}
		if first(q.Get("mport"), q.Get("ports")) == "" && first(q.Get("hopInterval"), q.Get("hop-interval")) != "" {
			fail("hopInterval")
		}
		duration("hopInterval", "hop_interval", false)
		duration("hop-interval", "hop_interval", false)
	case "tuic":
		s.Transport = "quic"
		allow("congestion_control", "congestion-controller", "udp_relay_mode", "udp-relay-mode", "udp_over_stream", "zero_rtt_handshake", "reduce-rtt", "heartbeat", "heartbeat-interval", "disable_sni")
		o["uuid"], o["password"] = user, password
		if !validUUID(user) || !hasPassword || password == "" {
			s.Unsupported = "TUIC v5 требует UUID и пароль; токен TUIC v4 не поддерживается"
		}
		if v := first(q.Get("congestion_control"), q.Get("congestion-controller")); v != "" {
			if v != "cubic" && v != "new_reno" && v != "bbr" {
				fail()
			}
			o["congestion_control"] = v
		}
		if v := first(q.Get("udp_relay_mode"), q.Get("udp-relay-mode")); v != "" {
			if v != "native" && v != "quic" {
				fail()
			}
			o["udp_relay_mode"] = v
		}
		for _, pair := range [][2]string{{"zero_rtt_handshake", "zero_rtt_handshake"}, {"reduce-rtt", "zero_rtt_handshake"}, {"udp_over_stream", "udp_over_stream"}, {"disable_sni", "disable_sni"}} {
			if v := q.Get(pair[0]); v != "" {
				b, err := strconv.ParseBool(v)
				if err != nil {
					fail()
				} else if pair[1] == "disable_sni" {
					tls[pair[1]] = b
				} else {
					o[pair[1]] = b
				}
			}
		}
		if o["udp_over_stream"] == true && o["udp_relay_mode"] != nil {
			fail()
		}
		duration("heartbeat", "heartbeat", false)
		duration("heartbeat-interval", "heartbeat", true)
	case "anytls":
		s.Transport = "tcp"
		o["password"] = auth
		allow("idle-session-check-interval", "idle-session-timeout", "min-idle-session", "idle_session_check_interval", "idle_session_timeout", "min_idle_session", "fp")
		if auth == "" {
			fail()
		}
		for _, pair := range [][2]string{{"idle-session-check-interval", "idle_session_check_interval"}, {"idle_session_check_interval", "idle_session_check_interval"}, {"idle-session-timeout", "idle_session_timeout"}, {"idle_session_timeout", "idle_session_timeout"}} {
			duration(pair[0], pair[1], false)
		}
		if v := first(q.Get("min-idle-session"), q.Get("min_idle_session")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 10000 {
				fail()
			} else {
				o["min_idle_session"] = n
			}
		}
		if fp := q.Get("fp"); fp != "" {
			tls["utls"] = object{"enabled": true, "fingerprint": fp}
		}
	case "shadowtls":
		s.Transport = "tcp"
		allow("version", "fp")
		version := first(q.Get("version"), "3")
		if version != "1" && version != "2" && version != "3" {
			fail()
		}
		n, _ := strconv.Atoi(version)
		o["version"], o["password"] = n, auth
		if fp := q.Get("fp"); fp != "" {
			tls["utls"] = object{"enabled": true, "fingerprint": fp}
		}
		// ShadowTLS alone wraps a stream, not an authenticated destination proxy.
		s.Unsupported = "ShadowTLS требует цепочки с внутренним прокси; цепочки пока не поддерживаются"
	case "ssh":
		allow("host_key", "host-key")
		delete(o, "tls")
		s.Transport, s.Security = "tcp", "ssh"
		o["user"], o["password"] = user, password
		if key := first(q.Get("host_key"), q.Get("host-key")); key != "" {
			o["host_key"] = []string{key}
		} else {
			s.Security = "ssh-unverified"
			s.Unsupported = "SSH требует явно заданного ключа хоста"
		}
		if user == "" || !hasPassword || password == "" {
			fail()
		}
	default:
		fail()
	}
	for key, values := range q {
		if len(values) != 1 {
			fail()
			if kind == "hysteria" || kind == "hysteria2" {
				s.Unsupported = parameterReason(key, "параметр задан несколько раз")
			}
		}
		if !allowed[key] && kind != "hysteria" && kind != "hysteria2" {
			fail()
		}
	}
	if kind == "hysteria" || kind == "hysteria2" {
		notes, badKey := hysteriaMetadata(q, allowed)
		s.Notes = append(s.Notes, notes...)
		if badKey != "" {
			s.Unsupported = parameterReason(badKey, "расширение транспорта или проверки сервера не поддерживается")
		}
	}
	if !endpoint(s.Address, s.Port) || u.Path != "" && u.Path != "/" {
		fail()
	}
	s.SingBox = marshal(o)
	return s
}

func validUUID(v string) bool {
	if len(v) != 36 || v[8] != '-' || v[13] != '-' || v[18] != '-' || v[23] != '-' {
		return false
	}
	b, err := hex.DecodeString(strings.ReplaceAll(v, "-", ""))
	return err == nil && len(b) == 16
}

// pinSHA256 pins the entire DER certificate, NOT its SPKI/public key.
func certificatePin(v string) (string, bool) {
	v = strings.ReplaceAll(strings.TrimSpace(v), ":", "")
	if b, err := hex.DecodeString(v); err == nil && len(b) == 32 {
		return base64.StdEncoding.EncodeToString(b), true
	}
	if b, ok := unbase64(v); ok && len(b) == 32 {
		return base64.StdEncoding.EncodeToString(b), true
	}
	return "", false
}

func hoppingPorts(v string) ([]string, bool) {
	parts := strings.Split(v, ",")
	if len(parts) > 256 {
		return nil, false
	}
	for i, part := range parts {
		part = strings.ReplaceAll(strings.TrimSpace(part), "-", ":")
		ends := strings.Split(part, ":")
		if len(ends) > 2 || port(ends[0]) == 0 {
			return nil, false
		}
		if len(ends) == 2 && (port(ends[1]) == 0 || port(ends[1]) < port(ends[0])) {
			return nil, false
		}
		if len(ends) == 1 {
			part += ":" + part
		}
		parts[i] = part
	}
	return parts, true
}

// singClash delegates to the exact same URI field validator to avoid format-
// specific differences in auth, pin semantics and unsafe TLS defaults.
func singClash(p object) model.Server {
	kind := strings.ToLower(str(p["type"]))
	isHysteria := kind == "hysteria" || kind == "hy" || kind == "hysteria2" || kind == "hy2"
	q := url.Values{}
	keys := map[string]string{
		"sni": "sni", "servername": "sni", "skip-cert-verify": "insecure",
		"fingerprint": "pinSHA256", "pinSHA256": "pinSHA256", "pin-sha256": "pin-sha256", "pcs": "pcs", "certificate": "unsupported-certificate",
		"obfs": "obfs", "obfs-password": "obfs-password", "obfs-param": "obfsParam",
		"ports": "ports", "hop-interval": "hop-interval", "up": "up", "down": "down",
		"up-speed": "up", "down-speed": "down", "auth": "auth", "auth-str": "auth-str",
		"congestion-controller": "congestion_control", "congestion-control": "congestion_control",
		"udp-relay-mode": "udp_relay_mode", "reduce-rtt": "reduce-rtt", "heartbeat-interval": "heartbeat-interval",
		"disable-sni": "disable_sni", "idle-session-check-interval": "idle-session-check-interval",
		"idle-session-timeout": "idle-session-timeout", "min-idle-session": "min-idle-session",
		"client-fingerprint": "fp", "version": "version", "host-key": "host_key",
	}
	unsupported := false
	badField := ""
	conflictField := ""
	paramValue := func(key string, value any) string {
		if b, ok := value.(bool); ok {
			return strconv.FormatBool(b)
		}
		switch value.(type) {
		case string, json.Number, float64, int:
			return str(value)
		default:
			badField = key
			return ""
		}
	}
	fields := make([]string, 0, len(p))
	for k := range p {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	for _, k := range fields {
		v := p[k]
		// Preserve distinct SNI aliases for the shared validator, including
		// typed scalar values; str(bool) would silently erase them.
		if isHysteria {
			switch hysteriaKey(k) {
			case "sni", "peer", "servername":
				q.Set(k, paramValue(k, v))
				continue
			}
		}
		switch k {
		case "name", "type", "server", "port", "uuid", "password", "username", "udp", "tfo", "tls":
			if (kind == "hysteria" || kind == "hy" || kind == "hysteria2" || kind == "hy2") && k == "udp" {
				q.Set("udp", paramValue(k, v))
			} else if k == "tfo" && v == true || k == "udp" && v == false || k == "tls" && v == false {
				unsupported = true
			}
		case "alpn":
			switch list := v.(type) {
			case []any:
				var a []string
				for _, e := range list {
					a = append(a, str(e))
				}
				q.Set("alpn", strings.Join(a, ","))
			default:
				q.Set("alpn", str(v))
			}
		default:
			if to, ok := keys[k]; ok {
				value := str(v)
				if kind == "hysteria" || kind == "hy" || kind == "hysteria2" || kind == "hy2" {
					value = paramValue(k, v)
				} else if b, ok := v.(bool); ok {
					value = strconv.FormatBool(b)
				}
				if previous := q.Get(to); previous != "" && previous != value {
					unsupported = true
					if isHysteria {
						conflictField = k
					}
				}
				if !isHysteria || value != "" || q.Get(to) == "" {
					q.Set(to, value)
				}
			} else if kind == "hysteria" || kind == "hy" || kind == "hysteria2" || kind == "hy2" {
				q.Set(k, paramValue(k, v))
			} else {
				unsupported = true
			}
		}
	}
	if !isHysteria && (p["servername"] != nil || p["sni"] != nil) {
		q.Set("sni", first(str(p["servername"]), str(p["sni"])))
	}
	auth := url.User(str(p["password"]))
	if kind == "hysteria" {
		auth = url.User(first(str(p["auth-str"]), str(p["auth"]), str(p["password"])))
		q.Del("auth")
		q.Del("auth-str")
		// Clash auth is base64 bytes; preserve its semantics, unlike URI auth.
		if v := str(p["auth"]); v != "" && str(p["auth-str"]) == "" {
			if b, ok := unbase64(v); ok {
				auth = url.User(string(b))
			} else {
				unsupported = true
			}
		}
		if v := str(p["obfs"]); v != "" {
			q.Set("obfs", "xplus")
			q.Set("obfsParam", v)
		}
	}
	if kind == "tuic" {
		auth = url.UserPassword(str(p["uuid"]), str(p["password"]))
	}
	if kind == "ssh" {
		auth = url.UserPassword(str(p["username"]), str(p["password"]))
	}
	u := &url.URL{Scheme: kind, Host: bracket(str(p["server"])) + ":" + str(p["port"]), User: auth, RawQuery: q.Encode()}
	var s model.Server
	if kind == "hy2" || kind == "hysteria2" {
		s = share(u.String())
	} else {
		s = singURI(u.String())
	}
	if kind == "hysteria" && str(p["auth"]) != "" && str(p["auth-str"]) == "" {
		var o object
		if json.Unmarshal(s.SingBox, &o) == nil {
			delete(o, "auth_str")
			o["auth"] = str(p["auth"])
			s.SingBox = marshal(o)
		}
	}
	s.Name = str(p["name"])
	if unsupported {
		s.Unsupported = "Расширенные или неподдерживаемые параметры Clash sing-box"
	}
	if conflictField != "" {
		s.Unsupported = parameterReason(conflictField, "конфликтующие значения параметра")
	}
	if badField != "" {
		s.Unsupported = parameterReason(badField, "ожидается скалярное значение параметра")
	}
	return s
}

func singOutbound(raw json.RawMessage) model.Server {
	var o object
	if json.Unmarshal(raw, &o) != nil || o == nil {
		return rejected("unknown", "Некорректный outbound sing-box", string(raw))
	}
	kind := strings.ToLower(str(o["type"]))
	s := model.Server{Core: "singbox", Protocol: kind, Name: str(o["tag"]), Address: str(o["server"]), Port: port(str(o["server_port"])), Security: "none", Transport: "tcp", SingBox: append(json.RawMessage(nil), raw...)}
	switch kind {
	case "hysteria", "hysteria2", "tuic":
		s.Transport = "quic"
	case "anytls", "shadowsocks", "vless", "vmess", "trojan", "socks", "http", "ssh", "naive":
	case "shadowtls":
		s.Unsupported = "ShadowTLS требует цепочки с внутренним прокси; цепочки пока не поддерживаются"
	default:
		s.Unsupported = "Тип sing-box не поддерживается как отдельный прокси-сервер"
	}
	if kind == "hysteria" || kind == "hysteria2" {
		if v, ok := o["server_ports"].(string); ok {
			o["server_ports"] = []any{v}
		}
		if list, ok := o["server_ports"].([]any); ok && len(list) > 0 {
			if len(list) > 256 {
				s.Unsupported = "Слишком много диапазонов портов sing-box"
			}
			// Metadata needs a representative real port, but the outbound keeps
			// the complete hopping range.
			parts := strings.FieldsFunc(str(list[0]), func(r rune) bool { return r == ':' || r == '-' || r == ',' })
			if len(parts) > 0 {
				s.Port = port(parts[0])
			} else {
				s.Port = 0
			}
			var normalized []string
			for _, v := range list {
				if ports, ok := hoppingPorts(str(v)); ok {
					normalized = append(normalized, ports...)
				} else {
					s.Unsupported = "Некорректный диапазон портов sing-box"
				}
			}
			o["server_ports"] = normalized
			delete(o, "server_port")
			s.SingBox = marshal(o)
		}
	}
	if kind == "ssh" && s.Port == 0 && o["server_port"] == nil {
		s.Port = 22
		o["server_port"] = 22
		s.SingBox = marshal(o)
	}
	if tls := mapping(o["tls"]); tls["enabled"] == true {
		s.Security = "tls"
		if tls["insecure"] == true {
			s.Security = "tls-insecure"
		}
	}
	if tls := mapping(o["tls"]); tls["certificate_public_key_sha256"] != nil {
		s.Notes = append(s.Notes, "Сервер проверяется по pin публичного ключа вместо CA и имени")
	}
	if kind == "ssh" {
		s.Security = "ssh"
		if o["host_key"] == nil || str(o["host_key"]) == "" && lenList(o["host_key"]) == 0 {
			s.Security = "ssh-unverified"
			s.Unsupported = "SSH требует явно заданного ключа хоста"
		}
	}
	if !endpoint(s.Address, s.Port) {
		s.Unsupported = "В outbound sing-box не заданы корректные адрес и порт"
	}
	if tls := mapping(o["tls"]); tls["certificate_sha256"] != nil {
		s.Unsupported = "Эта версия sing-box не поддерживает полный pin сертификата"
	}
	if unsafeSingValue(o) {
		s.Unsupported = "Outbound sing-box содержит внешние зависимости, файлы или системные параметры"
	}
	switch kind {
	case "hysteria", "hysteria2", "tuic", "anytls", "naive", "trojan":
		tls := mapping(o["tls"])
		if tls["enabled"] != true {
			s.Unsupported = "Для этого протокола требуется явный TLS"
		}
	}
	// Core Build performs the final version-specific validation; these checks
	// prevent commonly malformed entries from appearing as usable before Build.
	switch kind {
	case "tuic":
		if !validUUID(str(o["uuid"])) || str(o["password"]) == "" {
			s.Unsupported = "TUIC v5 требует UUID и пароль"
		}
	case "hysteria":
		if (str(o["up_mbps"]) == "" || str(o["up_mbps"]) == "0") && str(o["up"]) == "" || (str(o["down_mbps"]) == "" || str(o["down_mbps"]) == "0") && str(o["down"]) == "" {
			if (str(o["up_mbps"]) == "" || str(o["up_mbps"]) == "0") && str(o["up"]) == "" {
				o["up_mbps"] = 20
			}
			if (str(o["down_mbps"]) == "" || str(o["down_mbps"]) == "0") && str(o["down"]) == "" {
				o["down_mbps"] = 50
			}
			s.Notes = append(s.Notes, "Hysteria 1: если скорость не задана в настройках, запасные 20 Мбит/с вверх и 50 Мбит/с вниз для отсутствующих значений подписки")
			s.SingBox = marshal(o)
		}
	case "hysteria2", "anytls", "trojan":
		if str(o["password"]) == "" {
			s.Unsupported = "Не задан пароль sing-box"
		}
	}
	return s
}

func lenList(v any) int {
	if a, ok := v.([]any); ok {
		return len(a)
	}
	return 0
}

// A provider cannot make an imported outbound read files, bind interfaces,
// override routing or depend on config sections deliberately not imported.
// Recursive checks cover tls, transport, multiplex and future nested fields.
func unsafeSingValue(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for key, child := range v {
			switch key {
			case "detour", "domain_resolver", "bind_interface", "inet4_bind_address", "inet6_bind_address",
				"routing_mark", "reuse_addr", "netns", "network_namespace", "protect_path", "private_key",
				"private_key_passphrase", "client_certificate", "client_key", "client_metadata",
				"realm", "http_client", "download_detour", "strategy", "domain_strategy",
				"inbounds", "outbounds", "endpoints", "route", "routing", "dns", "experimental",
				"control_port", "listen", "listen_port", "plugin", "plugin_opts":
				return true
			}
			if strings.HasSuffix(key, "_path") || strings.HasSuffix(key, "_paths") || unsafeSingValue(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if unsafeSingValue(child) {
				return true
			}
		}
	}
	return false
}
