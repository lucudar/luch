package links

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"luch/internal/model"
)

// HY2 stays on the primary pinned Xray core, including supported Salamander,
// UDP hopping and full-certificate pins. Only sing-box-specific options select
// the second core. An unrepresentable combination remains visibly unsupported.
func hy2URI(raw string) model.Server {
	u, err := url.Parse(raw)
	if err != nil {
		return rejected("hysteria2", "Некорректная ссылка Hysteria2", raw)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return rejected("hysteria2", "Некорректные параметры Hysteria2", raw)
	}
	notes, badKey := normalizeHysteriaParams(q, true)
	if badKey != "" {
		return rejected("hysteria2", parameterReason(badKey, "некорректные, конфликтующие или неподдерживаемые параметры"), raw)
	}
	for key, values := range q {
		if len(values) != 1 {
			return rejected("hysteria2", parameterReason(key, "параметр задан несколько раз"), raw)
		}
	}
	bbr, ok := expandHY2FinalMask(q)
	if !ok {
		return rejected("hysteria2", parameterReason("fm", "параметры Hysteria2 некорректны, конфликтуют или не поддерживаются"), raw)
	}
	// fm may supply hopping ports. Only after expansion is a standalone
	// hopInterval known to be a harmless unused performance hint.
	moreNotes, badKey := normalizeHysteriaParams(q, true)
	notes = append(notes, moreNotes...)
	if badKey != "" {
		return rejected("hysteria2", parameterReason(badKey, "некорректные, конфликтующие или неподдерживаемые параметры"), raw)
	}
	// A sing-box-specific extension may delegate below. Pass the validated
	// expanded fields, never the unsupported raw fm extension.
	u.RawQuery = q.Encode()
	raw = u.String()
	allowed := map[string]bool{}
	for _, key := range []string{"security", "fp", "sni", "peer", "serverName", "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify", "alpn", "pinSHA256", "pin-sha256", "vcn", "ech", "obfs", "obfs-password", "minPacketSize", "maxPacketSize", "mport", "ports", "hopInterval", "hop-interval", "remarks", "up", "down", "upmbps", "downmbps", "up_mbps", "down_mbps"} {
		allowed[key] = true
	}
	known := map[string]bool{}
	for key := range allowed {
		known[key] = true
	}
	for _, key := range []string{"bbr_profile", "protocol", "auth", "auth-str", "obfsParam"} {
		known[key] = true
	}
	metadataNotes, badKey := hysteriaMetadata(q, known)
	notes = append(notes, metadataNotes...)
	if badKey != "" {
		return rejected("hysteria2", parameterReason(badKey, "расширение транспорта или проверки сервера не поддерживается"), raw)
	}
	u.RawQuery = q.Encode()
	raw = u.String()
	for key := range q {
		// Preserve the existing native sing-box Gecko-defaults path.
		// Explicit panel packet bounds use the proven Xray mapping below.
		geckoDefaults := key == "obfs" && q.Get(key) == "gecko" && q.Get("minPacketSize") == "" && q.Get("maxPacketSize") == ""
		if !allowed[key] || geckoDefaults || key == "obfs" && q.Get(key) != "" && q.Get(key) != "salamander" && q.Get(key) != "gecko" {
			// Never delegate an Xray-only trust/mask control to a URI
			// converter that cannot represent it.
			for _, extension := range []string{"vcn", "ech", "minPacketSize", "maxPacketSize"} {
				if q.Get(extension) != "" {
					return rejected("hysteria2", parameterReason(extension, "с параметрами sing-box не поддерживается"), raw)
				}
			}
			s := singURI(raw)
			s.Notes = append(s.Notes, notes...)
			if first(q.Get("pinSHA256"), q.Get("pin-sha256")) != "" {
				s.Unsupported = parameterReason("pinSHA256", "полный pin сертификата с параметрами sing-box не поддерживается")
			}
			return s
		}
	}
	p := port(u.Port())
	if p == 0 && u.Port() == "" {
		p = 443
	}
	s := model.Server{Core: "xray", Protocol: "hysteria2", Transport: "hysteria", Security: "tls", Address: u.Hostname(), Port: p, Name: u.Fragment}
	s.Notes = notes
	fail := func(keys ...string) {
		s.Unsupported = "Некорректные или неподдерживаемые параметры Hysteria2"
		if len(keys) > 0 {
			s.Unsupported = parameterReason(keys[0], "некорректное или неподдерживаемое значение Hysteria2")
		}
	}
	if v := q.Get("security"); v != "" && v != "tls" {
		fail("security")
	}
	auth := ""
	if u.User != nil {
		auth = u.User.Username()
		if password, ok := u.User.Password(); ok {
			auth += ":" + password
		}
	}
	if auth == "" || !endpoint(s.Address, s.Port) || u.Path != "" && u.Path != "/" {
		fail()
	}
	tls := object{"serverName": first(q.Get("sni"), q.Get("peer"), q.Get("serverName"), s.Address), "alpn": []string{"h3"}}
	if v := q.Get("fp"); v != "" {
		tls["fingerprint"] = v
		s.Notes = append(s.Notes, hyQUICFingerprintNote)
	}
	for _, key := range []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"} {
		if v := q.Get(key); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				fail(key)
			} else if b {
				tls["allowInsecure"] = true
				s.Security = "tls-insecure"
			}
		}
	}
	if v := q.Get("alpn"); v != "" {
		tls["alpn"] = strings.Split(v, ",")
	}
	if v := first(q.Get("pinSHA256"), q.Get("pin-sha256")); v != "" {
		if pins, ok := certificatePins(v); ok {
			// v26.12.22 takes a comma-separated scalar, NOT a JSON array.
			tls["pinnedPeerCertSha256"] = pins
			delete(tls, "allowInsecure")
			s.Security = "tls-pin"
			s.Notes = append(s.Notes, "Сертификат проверяется по pin из ссылки вместо обычной проверки цепочки и имени TLS")
		} else {
			fail("pinSHA256")
		}
	}
	if v := q.Get("vcn"); v != "" {
		// A leaf pin short-circuits Xray's explicit name verifier. The
		// importer cannot tell a CA pin from a leaf hash, so fail closed
		// rather than silently losing the provider's extra constraint.
		if first(q.Get("pinSHA256"), q.Get("pin-sha256")) != "" {
			fail("vcn")
		} else if names, ok := panelCertificateNames(v); ok {
			tls["verifyPeerCertByName"] = names
			delete(tls, "allowInsecure")
			if s.Security != "tls-pin" {
				s.Security = "tls"
			}
			s.Notes = append(s.Notes, "Имя сертификата проверяется по vcn вместо имени SNI")
		} else {
			fail("vcn")
		}
	}
	if v := q.Get("ech"); v != "" {
		if tls["allowInsecure"] == true {
			// Without a pin or explicit VCN, the narrow insecure adapter
			// cannot preserve ECH. Keep the offending field named.
			fail("ech")
		} else if panelInlineECH(v) {
			tls["echConfigList"] = v
		} else {
			fail("ech")
		}
	}
	stream := object{"network": "hysteria", "security": "tls", "tlsSettings": tls, "hysteriaSettings": object{"version": 2, "auth": auth}}
	var masks []any
	if method := q.Get("obfs"); method != "" {
		if method != "salamander" && method != "gecko" || q.Get("obfs-password") == "" {
			fail("obfs")
		} else {
			settings := object{"password": q.Get("obfs-password")}
			if method == "gecko" {
				minimum, errMin := strconv.Atoi(q.Get("minPacketSize"))
				maximum, errMax := strconv.Atoi(q.Get("maxPacketSize"))
				if errMin != nil || minimum < 1 || minimum > 2048 {
					fail("minPacketSize")
				} else if errMax != nil || maximum < minimum || maximum > 2048 {
					fail("maxPacketSize")
				} else if tls["allowInsecure"] == true {
					// The sing-box insecure adapter has no representation
					// for this Xray Gecko packet-size bound.
					fail("maxPacketSize")
				} else {
					settings["packetSize"] = strconv.Itoa(minimum) + "-" + strconv.Itoa(maximum)
				}
			}
			masks = append(masks, object{"type": "salamander", "settings": settings})
		}
	} else if q.Get("obfs-password") != "" {
		fail("obfs-password")
	}
	if q.Get("obfs") != "gecko" {
		for _, key := range []string{"minPacketSize", "maxPacketSize"} {
			if q.Get(key) != "" {
				fail(key)
			}
		}
	}
	if q.Get("mport") != "" && q.Get("ports") != "" && q.Get("mport") != q.Get("ports") {
		fail("mport")
	}
	if q.Get("hopInterval") != "" && q.Get("hop-interval") != "" && q.Get("hopInterval") != q.Get("hop-interval") {
		fail("hopInterval")
	}
	if v := first(q.Get("mport"), q.Get("ports")); v != "" {
		if ports, ok := hoppingPorts(v); ok {
			interval := 30
			if v := first(q.Get("hopInterval"), q.Get("hop-interval")); v != "" {
				if _, err := strconv.Atoi(v); err == nil {
					v += "s"
				}
				if d, err := time.ParseDuration(v); err == nil && d >= 5*time.Second && d%time.Second == 0 && d/time.Second <= 86400 {
					interval = int(d / time.Second)
				} else {
					s.Unsupported = parameterReason("hopInterval", "Xray Hysteria2 требует целое число секунд от 5 до 86400")
				}
			}
			var ranges []string
			for _, p := range ports {
				ends := strings.Split(p, ":")
				if len(ends) == 2 && ends[0] == ends[1] {
					ranges = append(ranges, ends[0])
				} else {
					ranges = append(ranges, strings.ReplaceAll(p, ":", "-"))
				}
			}
			masks = append(masks, object{"type": "udphop", "settings": object{"mode": "intervalRemote", "interval": interval, "remotePorts": strings.Join(ranges, ",")}})
		} else {
			fail("mport")
		}
	} else if q.Get("hopInterval") != "" || q.Get("hop-interval") != "" {
		fail("hopInterval")
	}
	for _, values := range q {
		if len(values) != 1 {
			fail()
		}
	}
	finalmask := object{}
	if len(masks) > 0 {
		finalmask["udp"] = masks
	}
	quic := object{}
	if bbr {
		quic["congestion"] = "bbr"
	}
	for _, direction := range []string{"up", "down"} {
		value := first(q.Get(direction), q.Get(direction+"mbps"), q.Get(direction+"_mbps"))
		if value != "" {
			value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(value, "Mbps"), "mbps"))
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > 1000000 {
				fail(direction)
			} else if n > 0 {
				quic["congestion"] = "brutal"
				if direction == "up" {
					quic["brutalUp"] = strconv.Itoa(n) + "mbps"
				} else {
					quic["brutalDown"] = strconv.Itoa(n) + "mbps"
				}
			}
		}
	}
	if len(quic) > 0 {
		finalmask["quicParams"] = quic
	}
	if len(finalmask) > 0 {
		stream["finalmask"] = finalmask
	}
	s.Outbound = marshal(object{"protocol": "hysteria", "settings": object{"version": 2, "address": s.Address, "port": s.Port}, "streamSettings": stream})
	return s
}
