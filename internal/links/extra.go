package links

import (
	"net/url"
	"strings"

	"luch/internal/model"
)

// Hysteria's share-link grammar allows a port list in the authority although
// net/url (correctly for ordinary URLs) only allows a single numeric port.
// Rewrite only that one known extension before using the normal URL parser.
func normalizeHoppingURI(raw string) (string, bool) {
	prefix, body, found := strings.Cut(raw, "://")
	if !found {
		return raw, false
	}
	cut := strings.IndexAny(body, "/?#")
	if cut < 0 {
		cut = len(body)
	}
	authority, rest := body[:cut], body[cut:]
	hostport := authority
	userinfo := ""
	if at := strings.LastIndex(hostport, "@"); at >= 0 {
		userinfo, hostport = hostport[:at+1], hostport[at+1:]
	}
	colon := strings.LastIndex(hostport, ":")
	if colon < 0 || strings.HasPrefix(hostport, "[") && !strings.Contains(hostport, "]:") {
		return raw, true
	}
	ports := hostport[colon+1:]
	if !strings.ContainsAny(ports, ",-") {
		return raw, true
	}
	ranges, ok := hoppingPorts(ports)
	if !ok {
		return raw, false
	}
	firstPort := strings.SplitN(ranges[0], ":", 2)[0]
	normalized := prefix + "://" + userinfo + hostport[:colon+1] + firstPort + rest
	u, err := url.Parse(normalized)
	if err != nil {
		return raw, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Get("mport") != "" || q.Get("ports") != "" {
		return raw, false
	}
	q.Set("mport", ports)
	u.RawQuery = q.Encode()
	return u.String(), true
}

func singShadowsocks(s model.Server, method, password string, q url.Values) model.Server {
	s.Core = "singbox"
	s.Outbound = nil
	s.SingBox = marshal(object{"type": "shadowsocks", "server": s.Address, "server_port": s.Port, "method": method, "password": password})
	for key := range q {
		if key != "remarks" {
			s.Unsupported = "Плагины и расширенные параметры Shadowsocks пока не поддерживаются"
		}
	}
	return s
}

func naiveURI(raw string) model.Server {
	u, err := url.Parse(raw)
	if err != nil {
		return rejected("naive", "Некорректная ссылка Naive", raw)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return rejected("naive", "Некорректные параметры Naive", raw)
	}
	p := port(u.Port())
	if u.Port() == "" {
		p = 443
	}
	s := model.Server{Core: "singbox", Protocol: "naive", Transport: "tcp", Security: "tls", Name: u.Fragment, Address: u.Hostname(), Port: p}
	tls := object{"enabled": true, "server_name": first(q.Get("sni"), s.Address)}
	o := object{"type": "naive", "server": s.Address, "server_port": s.Port, "tls": tls}
	if u.User != nil {
		o["username"] = u.User.Username()
		o["password"], _ = u.User.Password()
	}
	if !endpoint(s.Address, s.Port) || u.Path != "" && u.Path != "/" {
		s.Unsupported = "Некорректный адрес или параметры Naive"
	}
	for key := range q {
		if key != "sni" {
			s.Unsupported = "Расширенные параметры Naive пока не поддерживаются"
		}
	}
	s.SingBox = marshal(o)
	return s
}
