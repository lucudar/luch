package links

import (
	"encoding/base64"
	"net"
	"net/url"
	"slices"
	"strings"
)

// panelStreamTLS translates 3x-ui/v2rayN URI aliases, not native JSON
// schema. Values remain opaque to diagnostics. Xray 26.12.22 uses scalar
// comma-separated pinnedPeerCertSha256 and verifyPeerCertByName fields.
func panelStreamTLS(security string, stream object, q url.Values) []string {
	active := false
	for _, key := range []string{"pcs", "vcn", "ech", "pqv"} {
		for _, value := range q[key] {
			active = active || value != ""
		}
	}
	if !active {
		return nil
	}
	tls := mapping(stream["tlsSettings"])
	// Even a rejected alias must not enter Parse's insecure fallback and
	// overwrite the named failure or produce a different trust policy.
	delete(tls, "allowInsecure")
	fail := func(key, reason string) []string {
		return []string{parameterReason(key, reason)}
	}
	for _, key := range []string{"pcs", "vcn", "ech", "pqv", "security", "sni", "peer", "serverName", "fp", "alpn", "allowInsecure", "insecure", "pbk", "sid", "spx",
		"type", "headerType", "path", "host", "serviceName", "authority", "mode", "multiMode", "extra", "auth", "encryption", "flow"} {
		if len(q[key]) > 1 {
			return fail(key, "параметр задан несколько раз")
		}
	}
	name := ""
	for _, key := range []string{"sni", "peer", "serverName"} {
		if v := q.Get(key); v != "" {
			if name != "" && !strings.EqualFold(name, v) {
				return fail(key, "конфликтующие имена TLS")
			}
			name = v
		}
	}
	for _, key := range []string{"allowInsecure", "insecure"} {
		if invalidTLSBoolean(q.Get(key)) {
			return fail(key, "некорректное логическое значение")
		}
	}
	if q.Get("allowInsecure") != "" && q.Get("insecure") != "" && yes(q.Get("allowInsecure")) != yes(q.Get("insecure")) {
		return fail("insecure", "конфликтующие требования проверки TLS")
	}
	for _, key := range []string{"pcs", "vcn", "ech"} {
		if q.Get(key) != "" && security != "tls" {
			return fail(key, "параметр требует TLS")
		}
	}
	if v := q.Get("pqv"); v != "" {
		if security != "reality" {
			return fail("pqv", "проверка подписи ML-DSA-65 требует Reality")
		}
		key, err := base64.RawURLEncoding.Strict().DecodeString(v)
		if err != nil || len(key) != 1952 {
			return fail("pqv", "некорректный публичный ключ ML-DSA-65")
		}
		mapping(stream["realitySettings"])["mldsa65Verify"] = v
	}
	if v := q.Get("pcs"); v != "" {
		pins, ok := certificatePins(v)
		if !ok {
			return fail("pcs", "некорректный SHA256 полного сертификата")
		}
		// The pinned core returns immediately on a matching leaf pin,
		// BEFORE checking VCN. Do not promise an unenforceable conjunction.
		if q.Get("vcn") != "" {
			return fail("vcn", "одновременная проверка имени и pin листового сертификата не поддерживается Xray")
		}
		tls["pinnedPeerCertSha256"] = pins
	}
	if v := q.Get("vcn"); v != "" {
		names, ok := panelCertificateNames(v)
		if !ok {
			return fail("vcn", "некорректный список имён сертификата")
		}
		tls["verifyPeerCertByName"] = names
	}
	if v := q.Get("ech"); v != "" {
		if q.Get("pcs") == "" && q.Get("vcn") == "" && (yes(q.Get("allowInsecure")) || yes(q.Get("insecure"))) {
			return fail("ech", "ECH без проверки сертификата не поддерживается")
		}
		// Only direct ECHConfigList is supported here. DNS-discovered ECH
		// requires separate resolver/privacy policy and is not guessed.
		if !panelInlineECH(v) {
			return fail("ech", "требуется прямой ECHConfigList в base64; DNS-режим не поддерживается")
		}
		tls["echConfigList"] = v
	}
	return nil
}

func panelCertificateNames(value string) (string, bool) {
	if strings.Count(value, ",") >= 64 {
		return "", false
	}
	parts := strings.Split(value, ",")
	var names []string
	for _, raw := range parts {
		name := strings.TrimSpace(raw)
		if name == "" || len(name) > 253 {
			return "", false
		}
		if net.ParseIP(name) == nil {
			for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
				if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
					return "", false
				}
				for _, r := range label {
					if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
						return "", false
					}
				}
			}
		}
		name = strings.ToLower(name)
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ","), true
}

// Accept only bounded inline ECHConfigList framing. The pinned TLS core
// validates the standard configuration contents; DNS-discovered ECH requires
// its own resolver/privacy policy and must not silently change this interface.
func panelInlineECH(value string) bool {
	if len(value) > 87380 {
		return false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(data) < 6 || int(data[0])<<8|int(data[1]) != len(data)-2 {
		return false
	}
	remaining := data[2:]
	supported := false
	for len(remaining) >= 4 {
		size := int(remaining[2])<<8 | int(remaining[3])
		if size == 0 || size > len(remaining)-4 {
			return false
		}
		supported = supported || remaining[0] == 0xfe && remaining[1] == 0x0d
		remaining = remaining[4+size:]
	}
	return supported && len(remaining) == 0
}
