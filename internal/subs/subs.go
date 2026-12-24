// Package subs retrieves subscriptions without provider telemetry or side-channel APIs.
package subs

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"luch/internal/brand"
	"luch/internal/links"
	"luch/internal/model"
)

const (
	maxBody      = 8 << 20
	maxProfiles  = 8
	fetchTimeout = 25 * time.Second
)

// Fetch loads one subscription and its explicitly advertised routing profiles.
// HWID is opt-in, sent only to the subscription's origin, never to profile URLs.
// On error, LastError is safe to display; URLs, provider bodies and parser errors
// are deliberately not included. A routing error returns any parsed servers and
// a profile with SourceURL intact, so callers can retain and retry the profile.
func Fetch(ctx context.Context, sub model.Subscription, hwid string) (model.Subscription, []model.Server, []model.RoutingProfile, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	fail := func(err error) (model.Subscription, []model.Server, []model.RoutingProfile, error) {
		sub.LastError = err.Error()
		return sub, nil, nil, err
	}
	target, err := subscriptionURL(sub.URL)
	if err != nil {
		return fail(err)
	}
	if sub.ID == "" {
		sub.ID = digest("sub", target)
	}
	ua := sub.UserAgent
	if ua == "" {
		ua = brand.UserAgent()
	}
	client := &http.Client{
		Timeout: fetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("redirect limit")
			}
			if !validHTTP(req.URL) {
				return errors.New("redirect scheme")
			}
			prev := via[len(via)-1].URL
			if prev.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("TLS downgrade")
			}
			req.Header.Del("Referer")
			for _, prior := range via {
				if !sameOrigin(req.URL, prior.URL) {
					req.Header.Del("X-Hwid")
					req.Header.Del("Authorization")
					req.Header.Del("Cookie")
					break
				}
			}
			return nil
		},
	}
	body, headers, err := download(ctx, client, target, ua, hwid)
	if err != nil {
		return fail(err)
	}
	meta, routes, content := splitBody(decodeBody(body))
	// Resolve aliases per source: any HTTP alias takes precedence over body.
	get := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := headers[http.CanonicalHeaderKey(k)]; ok {
				return strings.TrimSpace(strings.Join(v, ""))
			}
		}
		for _, k := range keys {
			if v, ok := meta[k]; ok {
				return v
			}
		}
		return ""
	}
	if v := get("profile-title", "subscription-name"); v != "" {
		sub.Name = textValue(v)
	} else if v := get("content-disposition"); v != "" {
		if _, p, e := mime.ParseMediaType(v); e == nil {
			n := p["filename"]
			for _, ext := range []string{".txt", ".yaml", ".yml"} {
				n = strings.TrimSuffix(n, ext)
			}
			if n != "" {
				sub.Name = n
			}
		}
	}
	if v := get("announce"); v != "" {
		sub.Announce = textValue(v)
	}
	if v := get("support-url"); v != "" {
		sub.SupportURL = safeWeb(v)
	}
	if v := get("profile-web-page-url", "homepage"); v != "" {
		sub.WebURL = safeWeb(v)
	}
	if n, e := strconv.Atoi(get("profile-update-interval")); e == nil && n > 0 && n <= 8760 {
		sub.UpdateHours = n
	}
	if v := get("subscription-userinfo"); v != "" {
		stats := map[string]int64{}
		for _, part := range strings.Split(v, ";") {
			k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok {
				if n, e := strconv.ParseInt(strings.TrimSpace(val), 10, 64); e == nil && n >= 0 {
					stats[strings.TrimSpace(k)] = n
				}
			}
		}
		sub.Used = stats["upload"]
		if stats["download"] > math.MaxInt64-sub.Used {
			sub.Used = math.MaxInt64
		} else {
			sub.Used += stats["download"]
		}
		sub.Total, sub.ExpiresAt = stats["total"], stats["expire"]
	}
	servers, err := links.Parse(content)
	if err != nil && len(servers) == 0 {
		return fail(errors.New("Не удалось разобрать подписку: неподдерживаемый или повреждённый формат"))
	}
	if len(servers) == 0 {
		return fail(errors.New("Подписка не содержит серверов"))
	}
	sub.ServerIDs = nil
	seen := map[string]bool{}
	unique := servers[:0]
	for _, server := range servers {
		server.ID, server.SubID = "", ""
		raw, _ := json.Marshal(server)
		server.ID = digest("srv", sub.ID+"\x00"+string(raw))
		server.SubID = sub.ID
		if !seen[server.ID] {
			unique = append(unique, server)
			sub.ServerIDs = append(sub.ServerIDs, server.ID)
			seen[server.ID] = true
		}
	}
	servers = unique
	// An advertised HTTP routing family replaces its body counterpart.
	for _, key := range []string{"autorouting", "routing"} {
		if v, ok := headers[http.CanonicalHeaderKey(key)]; ok {
			delete(routes, key)
			if joined := strings.TrimSpace(strings.Join(v, "")); joined != "" {
				routes[key] = []string{joined}
			}
		} else if v, ok := meta[key]; ok {
			routes[key] = []string{v}
		}
	}
	var profiles []model.RoutingProfile
	var routeErr error
	// The documented INCY priority is autorouting before one-off routing;
	// within each family, an HTTP header has already replaced body values.
	// Keep returned profiles in that order for callers choosing profiles[0].
	for _, key := range []string{"autorouting", "routing"} {
		for _, value := range routes[key] {
			if len(profiles) >= maxProfiles {
				routeErr = errors.New("Слишком много профилей маршрутизации")
				break
			}
			profile, e := loadProfile(ctx, client, value, ua)
			if profile.ID != "" {
				profiles = append(profiles, profile)
			}
			if e != nil {
				routeErr = e
			}
		}
	}
	sub.UpdatedAt = time.Now().Unix()
	sub.LastError = ""
	if routeErr != nil {
		sub.LastError = routeErr.Error()
	}
	return sub, servers, profiles, routeErr
}

func digest(prefix, value string) string {
	h := sha256.Sum256([]byte(value))
	return prefix + "-" + hex.EncodeToString(h[:16])
}

func validHTTP(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Opaque == ""
}
func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}
func safeWeb(s string) string {
	u, e := url.Parse(s)
	if e == nil && validHTTP(u) {
		return s
	}
	return ""
}

func subscriptionURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	for depth := 0; depth < 4; depth++ {
		u, e := url.Parse(s)
		if e != nil {
			return "", errors.New("Некорректная ссылка подписки")
		}
		if validHTTP(u) {
			return s, nil
		}
		if u.Scheme != "happ" && u.Scheme != "incy" {
			return "", errors.New("Подписка должна использовать HTTP или HTTPS")
		}
		if strings.HasPrefix(strings.ToLower(u.Host), "crypt") {
			return "", errors.New("Зашифрованная ссылка не поддерживается; запросите обычную HTTP/HTTPS ссылку подписки")
		}
		if u.Host != "add" {
			return "", errors.New("Неизвестная команда ссылки подписки")
		}
		if v := u.Query().Get("url"); v != "" && (u.Path == "" || u.Path == "/") {
			s = v
		} else {
			// Preserve the inner subscription query verbatim.
			s = strings.TrimPrefix(s, u.Scheme+"://add/")
			if decoded, e := url.PathUnescape(s); e == nil && !strings.Contains(s, "://") {
				s = decoded
			}
		}
	}
	return "", errors.New("Превышена вложенность ссылок подписки")
}

func download(ctx context.Context, client *http.Client, target, ua, hwid string) ([]byte, http.Header, error) {
	u, err := url.Parse(target)
	if err != nil || !validHTTP(u) {
		return nil, nil, errors.New("Недопустимый URL загрузки")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, errors.New("Не удалось создать запрос")
	}
	req.Header.Set("User-Agent", ua)
	if ClientForUserAgent(ua) == "happ" {
		// Explicit compatibility mode still accepts links/base64 and JSON.
		// Never advertise HTML: several panels choose their web page first.
		req.Header.Set("Accept", "application/json, text/plain;q=0.9, */*;q=0.1")
	}
	if hwid != "" {
		req.Header.Set("X-Hwid", hwid)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, errors.New("Загрузка отменена или превышено время ожидания")
		}
		return nil, nil, errors.New("Не удалось загрузить данные: проверьте сеть, TLS и перенаправления")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("Сервер вернул HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBody {
		return nil, nil, errors.New("Превышен размер загрузки (8 МиБ)")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, nil, errors.New("Не удалось прочитать ответ сервера")
	}
	if len(raw) > maxBody {
		return nil, nil, errors.New("Превышен размер загрузки (8 МиБ)")
	}
	return raw, resp.Header, nil
}

func decode64(s string) ([]byte, bool) {
	s = strings.Join(strings.Fields(s), "")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, e := enc.DecodeString(s); e == nil {
			return b, true
		}
	}
	return nil, false
}
func textValue(s string) string {
	if strings.HasPrefix(s, "base64:") {
		if b, ok := decode64(strings.TrimPrefix(s, "base64:")); ok {
			return string(b)
		}
		return ""
	}
	return s
}
func decodeBody(b []byte) string {
	s := strings.TrimPrefix(strings.TrimSpace(string(b)), "\ufeff")
	// Exactly one outer base64 layer: no unbounded recursive decoding.
	if raw, ok := decode64(s); ok {
		return strings.TrimPrefix(strings.TrimSpace(string(raw)), "\ufeff")
	}
	return s
}

func splitBody(s string) (map[string]string, map[string][]string, string) {
	meta, routes := map[string]string{}, map[string][]string{}
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") {
			if k, v, ok := strings.Cut(strings.TrimPrefix(trim, "#"), ":"); ok {
				meta[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
			continue
		}
		_, family, ok := routingValue(trim)
		if ok {
			routes[family] = append(routes[family], trim)
			continue
		}
		lines = append(lines, line)
	}
	return meta, routes, strings.Join(lines, "\n")
}

func routingValue(s string) (string, string, bool) {
	for _, scheme := range []string{"happ://", "incy://", "://"} {
		for _, family := range []string{"routing", "autorouting"} {
			prefix := scheme + family + "/"
			if strings.HasPrefix(s, prefix) {
				v := strings.TrimPrefix(s, prefix)
				for _, action := range []string{"onadd/", "add/"} {
					v = strings.TrimPrefix(v, action)
				}
				return v, family, true
			}
		}
	}
	return s, "", false
}

func loadProfile(ctx context.Context, client *http.Client, value, ua string) (model.RoutingProfile, error) {
	value, _, _ = routingValue(strings.TrimSpace(value))
	p := model.RoutingProfile{ID: digest("route", value), Name: "Маршрутизация"}
	var raw []byte
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		p.SourceURL = value
		b, _, e := download(ctx, client, value, ua, "")
		if e != nil {
			return p, errors.New("Не удалось загрузить профиль маршрутизации")
		}
		raw = []byte(decodeBody(b))
	} else {
		raw = []byte(value)
		if !json.Valid(raw) {
			v := strings.TrimPrefix(value, "base64:")
			if b, ok := decode64(v); ok {
				raw = b
			}
		}
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return p, errors.New("Профиль маршрутизации должен содержать JSON-объект")
	}
	p.Raw = append(json.RawMessage(nil), raw...)
	for _, key := range []string{"Name", "name"} {
		var n string
		if json.Unmarshal(obj[key], &n) == nil && n != "" {
			p.Name = n
			break
		}
	}
	return p, nil
}
