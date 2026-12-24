package links

import (
	"encoding/base64"
	"encoding/hex"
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
	allowed := map[string]bool{}
	for _, key := range []string{"sni", "peer", "serverName", "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify", "alpn", "pinSHA256", "pin-sha256", "obfs", "obfs-password", "mport", "ports", "hopInterval", "hop-interval", "remarks", "up", "down", "upmbps", "downmbps", "up_mbps", "down_mbps"} {
		allowed[key] = true
	}
	for key := range q {
		if !allowed[key] || key == "obfs" && q.Get(key) != "" && q.Get(key) != "salamander" {
			s := singURI(raw)
			if first(q.Get("pinSHA256"), q.Get("pin-sha256")) != "" {
				s.Unsupported = "Полный pin сертификата с параметрами sing-box не поддерживается"
			}
			return s
		}
	}
	p := port(u.Port())
	if p == 0 && u.Port() == "" {
		p = 443
	}
	s := model.Server{Core: "xray", Protocol: "hysteria2", Transport: "hysteria", Security: "tls", Address: u.Hostname(), Port: p, Name: u.Fragment}
	fail := func() {
		s.Unsupported = "Некорректные или неподдерживаемые параметры Hysteria2"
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
	for _, key := range []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"} {
		if v := q.Get(key); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				fail()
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
		if pin, ok := certificatePin(v); ok {
			b, _ := base64.StdEncoding.DecodeString(pin)
			tls["pinnedPeerCertSha256"] = hex.EncodeToString(b)
			delete(tls, "allowInsecure")
			s.Security = "tls-pin"
			s.Notes = append(s.Notes, "Сертификат проверяется по pin из ссылки вместо обычной проверки цепочки и имени TLS")
		} else {
			fail()
		}
	}
	stream := object{"network": "hysteria", "security": "tls", "tlsSettings": tls, "hysteriaSettings": object{"version": 2, "auth": auth}}
	var masks []any
	if method := q.Get("obfs"); method != "" {
		if method != "salamander" || q.Get("obfs-password") == "" {
			fail()
		} else {
			masks = append(masks, object{"type": "salamander", "settings": object{"password": q.Get("obfs-password")}})
		}
	} else if q.Get("obfs-password") != "" {
		fail()
	}
	if q.Get("mport") != "" && q.Get("ports") != "" && q.Get("mport") != q.Get("ports") {
		fail()
	}
	if q.Get("hopInterval") != "" && q.Get("hop-interval") != "" && q.Get("hopInterval") != q.Get("hop-interval") {
		fail()
	}
	if v := first(q.Get("mport"), q.Get("ports")); v != "" {
		if ports, ok := hoppingPorts(v); ok {
			interval := 30
			if v := first(q.Get("hopInterval"), q.Get("hop-interval")); v != "" {
				if _, err := strconv.Atoi(v); err == nil {
					v += "s"
				}
				if d, err := time.ParseDuration(v); err == nil && d >= time.Second && d%time.Second == 0 && d/time.Second <= 86400 {
					interval = int(d / time.Second)
				} else {
					fail()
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
			fail()
		}
	} else if q.Get("hopInterval") != "" || q.Get("hop-interval") != "" {
		fail()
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
	for _, direction := range []string{"up", "down"} {
		value := first(q.Get(direction), q.Get(direction+"mbps"), q.Get(direction+"_mbps"))
		if value != "" {
			value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(value, "Mbps"), "mbps"))
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > 1000000 {
				fail()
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
