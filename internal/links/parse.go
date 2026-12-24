// Package links imports untrusted, offline subscription content. It never fetches
// URLs, logs input, executes deeplink commands or decrypts another app's links.
package links

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"luch/internal/model"
)

const (
	maxBytes   = 8 << 20
	maxServers = 10000
	maxDepth   = 6
)

var clashKey = regexp.MustCompile(`(?m)^(?:proxies|"proxies"|'proxies')\s*:`)

// Parse accepts share links, base64 subscriptions, Clash YAML, Xray/sing-box JSON
// configurations and plain Happ/INCY import/add wrappers. It is entirely offline.
//
// Recognized but malformed/unsupported entries remain in the result with an
// Unsupported reason; a bad entry does not discard its neighbours. Errors describe
// only an invalid/empty envelope or a resource limit and never include input data.
// The caller must not log the returned servers: configurations contain secrets.
// IDs are deterministic content hashes; SubID and Country are left to the caller.
func Parse(text string) ([]model.Server, error) {
	if len(text) > maxBytes {
		return nil, errors.New("Содержимое подписки превышает допустимый размер")
	}
	items, err := parse(text, 0)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, errors.New("Серверы в содержимом не найдены")
	}
	if len(items) > maxServers {
		return nil, errors.New("Слишком много серверов в подписке")
	}
	for i := range items {
		var nativePinRejected bool
		items[i], nativePinRejected = nativeHysteriaPinMetadata(items[i])
		if !nativePinRejected {
			items[i] = nativeHY1(items[i])
		}
		if items[i].Core == "" && len(items[i].Outbound) > 0 {
			items[i].Core = "xray"
		}
		items[i] = xrayPinMetadata(items[i])
		// Explicit insecure flags must be visible, not just buried in a config.
		var xo struct {
			Stream struct {
				TLS struct {
					Insecure bool `json:"allowInsecure"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		}
		if json.Unmarshal(items[i].Outbound, &xo) == nil && xo.Stream.TLS.Insecure {
			items[i].Security = "tls-insecure"
			items[i].Notes = append(items[i].Notes, "Проверка сертификата отключена в ссылке: сервер могут подменить")
			if !nativePinRejected {
				items[i] = insecureFallback(items[i])
			}
		}
		var so struct {
			TLS struct {
				Insecure bool `json:"insecure"`
			} `json:"tls"`
		}
		if json.Unmarshal(items[i].SingBox, &so) == nil && so.TLS.Insecure && !slices.Contains(items[i].Notes, "Проверка сертификата отключена в ссылке: сервер могут подменить") {
			items[i].Security = "tls-insecure"
			items[i].Notes = append(items[i].Notes, "Проверка сертификата отключена в ссылке: сервер могут подменить")
		}
		const hy1Trial = "Hysteria 1 работает в пробном режиме: большие передачи могут зависнуть"
		if items[i].Core == "singbox" && items[i].Protocol == "hysteria" && !slices.Contains(items[i].Notes, hy1Trial) {
			items[i].Notes = append(items[i].Notes, hy1Trial)
		}
		items[i] = applyProtocolGate(items[i])
		if items[i].Name == "" {
			items[i].Name = "Сервер " + items[i].Protocol
		}
		if items[i].ID == "" {
			b, _ := json.Marshal(items[i])
			items[i].ID = digest(b)
		}
	}
	return items, nil
}

func parse(text string, depth int) ([]model.Server, error) {
	if depth > maxDepth {
		return nil, errors.New("Слишком много вложенных оболочек импорта")
	}
	text = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text), "\ufeff"))
	if text == "" {
		return nil, errors.New("Пустое содержимое подписки")
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return parseJSON([]byte(text))
	}
	// Decode only a base64-looking entire envelope; a share link is never decoded
	// speculatively. Std/URL-safe, padded/unpadded and folded bodies are supported.
	if !strings.Contains(text, "://") && !strings.Contains(text, ":") {
		if decoded, ok := unbase64(text); ok && string(decoded) != text {
			return parse(string(decoded), depth+1)
		}
	}
	if clashKey.MatchString(text) || strings.HasPrefix(text, "---") {
		return parseClash(text)
	}
	var out []model.Server
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		// Subscription metadata belongs to subs/routing, not to a server.
		if !strings.Contains(line, "://") {
			continue
		}
		scheme := strings.ToLower(strings.SplitN(line, "://", 2)[0])
		if scheme == "happ" || scheme == "incy" {
			items, err := deeplink(line, depth+1)
			if err != nil {
				out = append(out, rejected(scheme, "Некорректное содержимое ссылки импорта", line))
			} else {
				out = append(out, items...)
			}
		} else {
			out = append(out, share(line))
		}
		if len(out) > maxServers {
			return nil, errors.New("Слишком много серверов в подписке")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("Формат подписки не распознан")
	}
	return out, nil
}

func deeplink(raw string, depth int) ([]model.Server, error) {
	body := strings.SplitN(raw, "://", 2)[1]
	command, payload, _ := strings.Cut(body, "/")
	command = strings.ToLower(command)
	if strings.HasPrefix(command, "crypt") || strings.HasPrefix(command, "encrypted") {
		return []model.Server{rejected("deeplink", "Зашифрованная ссылка другого приложения не поддерживается", raw)}, nil
	}
	if command != "import" && command != "add" {
		// Also accept import?url=... / import?data=... without executing commands.
		if u, err := url.Parse(raw); err == nil && (u.Host == "import" || u.Host == "add") {
			payload = first(u.Query().Get("url"), u.Query().Get("data"))
			command = u.Host
		}
	}
	if command != "import" && command != "add" {
		return []model.Server{rejected("deeplink", "Команда приложения или профиль маршрутизации не является сервером", raw)}, nil
	}
	if strings.HasPrefix(payload, "?") {
		q, err := url.ParseQuery(strings.TrimPrefix(payload, "?"))
		if err == nil {
			payload = first(q.Get("url"), q.Get("data"))
		}
	}
	// Unescape only an encoded whole payload. Unescaping a raw URI here would
	// prematurely turn an escaped ampersand/password separator into syntax.
	if !strings.Contains(payload, "://") {
		if decoded, err := url.PathUnescape(payload); err == nil {
			payload = decoded
		}
	}
	if strings.HasPrefix(payload, "https://") || strings.HasPrefix(payload, "http://") {
		return []model.Server{rejected("subscription", "Ссылка подписки требует загрузки через менеджер подписок", raw)}, nil
	}
	return parse(payload, depth)
}

func unbase64(s string) ([]byte, bool) {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return nil, false
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := encoding.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

func rejected(protocol, reason, raw string) model.Server {
	return model.Server{ID: digest([]byte(raw)), Protocol: protocol, Unsupported: reason}
}

func first(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func marshal(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

type object = map[string]any

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return string(x)
	case float64:
		return fmt.Sprintf("%g", x)
	case int:
		return fmt.Sprint(x)
	}
	return ""
}
