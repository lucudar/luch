package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"

	"luch/internal/model"
)

// Redaction: subscription URLs, UUIDs, passwords and keys never reach logs or diagnostics.
var redactors = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?i)\b(vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|wireguard|socks|happ|incy)://\S+`), "$1://[скрыто]"},
	{regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`), "[адрес скрыт]"},
	{regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`), "[uuid]"},
	{regexp.MustCompile(`(?i)("?(?:password|pass|auth|id|privateKey|publicKey|shortId|psk|preSharedKey|secretKey|token|user)"?\s*[:=]\s*)"[^"]*"`), `$1"[скрыто]"`},
	{regexp.MustCompile(`(?i)\b(password|pass|token|key)=([^&\s]+)`), "$1=[скрыто]"},
}

// Redact removes keys, subscription addresses and public IP addresses. It labels IPs
// with a key that lives only in this process; the App uses its own Redactor, whose key
// is kept in the state file so labels stay the same between runs.
func Redact(s string) string { return defaultRedactor.Redact(s) }

var defaultRedactor = NewRedactor(nil)

// Redactor hides what identifies the person's servers and subscriptions: keys, URLs,
// server domains (address, SNI, Host header, also from full Xray JSON), subscription and
// profile hosts, and every public IPv4/IPv6 address. Each hidden host becomes a stable
// label (srv-1a2b3c for a server, sub-… for a subscription or profile host, ip-… for any
// other IP), HMAC-SHA256 of the host under a per-install key: the same server reads the
// same in every line and file, but the label cannot be turned back into the address.
// Loopback, private, documentation (test), TUN, FakeDNS and well-known public DNS
// addresses stay visible.
type Redactor struct {
	st atomic.Pointer[redactState]
}

type redactState struct {
	key         []byte
	known       map[string]string // normalized host -> label prefix ("srv", "sub")
	reportHosts map[string]string // also includes single-label hosts, only hidden in reports
	reportNames map[string]reportIdentity
	sig         [32]byte // of the input SetKnown last built known from
}

type reportIdentity struct{ kind, host string }

// NewRedactor uses key for labels (nil = a random key for this process).
func NewRedactor(key []byte) *Redactor {
	if len(key) == 0 {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	r := &Redactor{}
	r.st.Store(&redactState{key: key, known: map[string]string{}})
	return r
}

// SetKey changes the label key (after the state file with the saved key is loaded).
func (r *Redactor) SetKey(key []byte) {
	if len(key) == 0 {
		return
	}
	old := r.st.Load()
	r.st.Store(&redactState{key: key, known: old.known, reportHosts: old.reportHosts, reportNames: old.reportNames, sig: old.sig})
}

// SetKnown replaces the known hosts from the saved servers, subscriptions and profiles.
// Hosts seen before stay known, so lines logged earlier in this run read the same.
func (r *Redactor) SetKnown(servers []model.Server, subs []model.Subscription, profiles []model.RoutingProfile) {
	old := r.st.Load()
	h := sha256.New()
	// Include config contents and names: equal-length SNI/Host changes must invalidate
	// this cache too. Quoting makes the fields unambiguous even for malformed JSON.
	for _, s := range servers {
		fmt.Fprintf(h, "%q %q %q %q %q %q\n", s.ID, s.Address, s.Name, []byte(s.Outbound), []byte(s.FullConfig), []byte(s.SingBox))
	}
	for _, s := range subs {
		fmt.Fprintf(h, "%q %q %q %q\n", s.Name, s.URL, s.SupportURL, s.WebURL)
	}
	for _, p := range profiles {
		fmt.Fprintf(h, "%q %q\n", p.Name, p.SourceURL)
	}
	var sig [32]byte
	copy(sig[:], h.Sum(nil))
	if sig == old.sig {
		return
	}
	known := make(map[string]string, len(old.known)+len(servers)*2)
	for k, v := range old.known {
		known[k] = v
	}
	reportHosts := make(map[string]string)
	for k, v := range old.reportHosts {
		reportHosts[k] = v
	}
	reportNames := make(map[string]reportIdentity)
	for k, v := range old.reportNames {
		reportNames[k] = v
	}
	addName := func(name, kind, host string) {
		if name != "" {
			if reportNames[name].kind == "srv" && kind != "srv" {
				return
			}
			host = normHost(host)
			if host == "" {
				host = name
			}
			if ascii, err := idna.ToASCII(host); err == nil {
				host = ascii
			}
			reportNames[name] = reportIdentity{kind, host}
		}
	}
	add := func(host, kind string) {
		h := host
		if x, _, err := net.SplitHostPort(h); err == nil {
			h = x
		}
		h = normHost(h)
		if h != "" {
			if reportHosts[h] != "srv" {
				reportHosts[h] = kind
			}
		}
		for _, h := range hostForms(host) {
			if reportHosts[h] != "srv" {
				reportHosts[h] = kind
			}
			if prev, ok := known[h]; !ok || prev != "srv" {
				known[h] = kind
			}
		}
	}
	for _, s := range servers {
		addName(s.Name, "srv", s.Address)
		add(s.Address, "srv")
		for _, raw := range []json.RawMessage{s.Outbound, s.FullConfig, s.SingBox} {
			for _, h := range jsonHosts(raw) {
				add(h, "srv")
			}
		}
	}
	for _, s := range subs {
		addName(s.Name, "sub", urlHost(s.URL))
		for _, u := range []string{s.URL, s.SupportURL, s.WebURL} {
			add(urlHost(u), "sub")
		}
	}
	for _, p := range profiles {
		addName(p.Name, "sub", urlHost(p.SourceURL))
		add(urlHost(p.SourceURL), "sub")
	}
	r.st.Store(&redactState{key: old.key, known: known, reportHosts: reportHosts, reportNames: reportNames, sig: sig})
}

// Label returns how host appears after redaction ("" host stays "").
func (r *Redactor) Label(host string) string {
	if host == "" {
		return ""
	}
	return r.Redact(host)
}

var (
	reIPv6   = regexp.MustCompile(`(?i)(^|[^0-9a-z:._-])((?:[0-9a-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{1,4})?(?:%[0-9a-z_.-]+)?)`)
	reIPv4   = regexp.MustCompile(`(^|[^0-9a-zA-Z._-])((?:\d{1,3}\.){3}\d{1,3})`)
	reDomain = regexp.MustCompile(`(^|[^\p{L}\p{N}_.-])([\p{L}\p{N}](?:[\p{L}\p{N}_-]*[\p{L}\p{N}])?(?:\.[\p{L}\p{N}](?:[\p{L}\p{N}_-]*[\p{L}\p{N}])?)+)`)
)

// Redact applies the key patterns, then hides hosts.
func (r *Redactor) Redact(s string) string {
	for _, x := range redactors {
		s = x.re.ReplaceAllString(s, x.with)
	}
	st := r.st.Load()
	ip := func(tok string) (string, bool) {
		a, err := netip.ParseAddr(tok)
		if err != nil {
			return "", false
		}
		a = a.Unmap().WithZone("")
		if visibleIP(a) {
			return tok, true
		}
		kind := st.known[a.String()]
		if kind == "" {
			kind = "ip"
		}
		return st.label(kind, a.String()), true
	}
	s = replaceGroup(s, reIPv6, ip)
	s = replaceGroup(s, reIPv4, ip)
	if len(st.known) > 0 {
		s = replaceGroup(s, reDomain, func(tok string) (string, bool) {
			if _, err := netip.ParseAddr(tok); err == nil {
				return "", false // IPs were decided above (visible ones stay)
			}
			h := normHost(tok)
			if kind, ok := st.known[h]; ok {
				if a, err := idna.ToASCII(h); err == nil {
					h = a // one label for both spellings of an IDN domain
				}
				return st.label(kind, h), true
			}
			return "", false
		})
	}
	return s
}

func (st *redactState) label(kind, host string) string {
	m := hmac.New(sha256.New, st.key)
	m.Write([]byte(host))
	return kind + "-" + hex.EncodeToString(m.Sum(nil))[:6]
}

// replaceGroup replaces group 2 of every match by fn's result (group 1 is the boundary).
func replaceGroup(s string, re *regexp.Regexp, fn func(string) (string, bool)) string {
	idx := re.FindAllStringSubmatchIndex(s, -1)
	if idx == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		tok := s[m[4]:m[5]]
		rep, ok := fn(tok)
		if !ok || rep == tok {
			continue
		}
		b.WriteString(s[last:m[4]])
		b.WriteString(rep)
		last = m[5]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

var visibleNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range []string{
		"0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
		"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", // documentation / test (RFC 5737)
		"198.18.0.0/15", // FakeDNS pool, benchmarking
		"224.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8", "2001:db8::/32", // fc00::/7 has the TUN fdfe:dcba:9876:: and FakeDNS fc00::/18
		// public DNS resolvers: not servers, useful to see
		"1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32", "77.88.8.8/32", "77.88.8.1/32",
		"2606:4700:4700::1111/128", "2606:4700:4700::1001/128", "2001:4860:4860::8888/128", "2001:4860:4860::8844/128",
	} {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

func visibleIP(a netip.Addr) bool {
	for _, p := range visibleNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func normHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return h
}

// hostForms: the normalized host plus its punycode / Unicode twin.
func hostForms(host string) []string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	h := normHost(host)
	if h == "" || h == "localhost" {
		return nil
	}
	out := []string{h}
	if _, err := netip.ParseAddr(h); err == nil {
		return out
	}
	if !strings.Contains(h, ".") {
		return nil
	}
	if a, err := idna.ToASCII(h); err == nil && a != h {
		out = append(out, a)
	}
	if u, err := idna.ToUnicode(h); err == nil && u != h {
		out = append(out, u)
	}
	return out
}

func urlHost(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// hostKeys are the Xray JSON keys that hold a server's host names.
var hostKeys = map[string]bool{"address": true, "servername": true, "server_name": true, "sni": true, "host": true, "authority": true, "server": true, "peer": true, "endpoint": true, "fakehost": true}

func jsonHosts(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				walk(x, strings.ToLower(k))
			}
		case []any:
			for _, x := range t {
				walk(x, key)
			}
		case string:
			if hostKeys[key] {
				for _, h := range strings.Split(t, ",") {
					out = append(out, strings.TrimSpace(h))
				}
			}
		}
	}
	walk(v, "")
	return out
}

type logRing struct {
	mu     sync.Mutex
	lines  []string
	max    int
	emit   func(string)
	redact func(string) string
}

func newLogRing(max int) *logRing { return &logRing{max: max, redact: Redact} }

func (l *logRing) add(src, line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	line = fmt.Sprintf("%s [%s] %s", time.Now().Format("15:04:05"), src, l.redact(line))
	l.mu.Lock()
	l.lines = append(l.lines, line)
	if len(l.lines) > l.max {
		l.lines = append([]string(nil), l.lines[len(l.lines)-l.max:]...)
	}
	emit := l.emit
	l.mu.Unlock()
	if emit != nil {
		emit(line)
	}
}

func (l *logRing) last(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.lines) {
		n = len(l.lines)
	}
	return append([]string(nil), l.lines[len(l.lines)-n:]...)
}
