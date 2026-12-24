// Package linkreg classifies browser imports without returning secret URLs to the UI.
package linkreg

import (
	"errors"
	"net/url"
	"strings"
)

var errLink = errors.New("Неподдерживаемая ссылка")

// Classify returns only the kind and hostname. Encrypted app payloads are opaque.
// Documented forms: happ.su/main/dev-docs and docs.incy.cc/llms-full.txt.
func Classify(link string) (kind, host string, err error) {
	if len(link) > 64<<10 || strings.ContainsAny(link, "\x00\r\n") {
		return "", "", errLink
	}
	u, e := url.Parse(link)
	if e != nil {
		return "", "", errLink
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "hysteria", "tuic", "anytls":
		if len(link) <= len(scheme)+3 {
			return "", "", errLink
		}
		return "server", "", nil
	case "https":
		if u.Hostname() == "" || u.User != nil {
			return "", "", errLink
		}
		return "subscription", u.Hostname(), nil
	case "happ", "incy", "luch":
		// Split the original tail: url.Parse would treat an inner # as an outer fragment.
		_, tail, ok := strings.Cut(link, "://")
		if !ok {
			return "", "", errLink
		}
		action, payload, _ := strings.Cut(tail, "/")
		action = strings.ToLower(action)
		switch action {
		case "crypt", "crypt1", "crypt2", "crypt3", "crypt4", "crypt5":
			if payload != "" {
				return "subscription", "", nil
			}
		case "routing", "autorouting":
			op, content, _ := strings.Cut(payload, "/")
			if (op == "add" || op == "onadd") && content != "" {
				return "profile", "", nil
			}
			if action == "routing" && payload == "off" {
				return "profile", "", nil
			}
		case "add", "import":
			if payload == "" {
				break
			}
			inner := payload
			if !strings.Contains(inner, "://") {
				inner, e = url.PathUnescape(inner)
				if e != nil {
					break
				}
			}
			// Non-URL import payloads are intentionally not guessed.
			k, h, e := classifyInner(inner)
			if e == nil {
				return k, h, nil
			}
		}
	}
	return "", "", errLink
}
func classifyInner(s string) (string, string, error) {
	u, e := url.Parse(s)
	if e != nil {
		return "", "", errLink
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "hysteria", "tuic", "anytls":
		return Classify(s)
	}
	return "", "", errLink
}

// FromArgs accepts an explicit --open value or the first recognized positional link.
func FromArgs(args []string) (string, bool) {
	for i, a := range args {
		if a == "--open" {
			if i+1 < len(args) {
				if _, _, e := Classify(args[i+1]); e == nil {
					return args[i+1], true
				}
			}
			return "", false
		}
		if strings.HasPrefix(a, "--open=") {
			s := strings.TrimPrefix(a, "--open=")
			if _, _, e := Classify(s); e == nil {
				return s, true
			}
			return "", false
		}
	}
	for _, a := range args {
		if _, _, e := Classify(a); e == nil {
			return a, true
		}
	}
	return "", false
}
func validScheme(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i, c := range s {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			continue
		}
		return false
	}
	return true
}
