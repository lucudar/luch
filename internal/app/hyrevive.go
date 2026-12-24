package app

import (
	"slices"
	"strings"

	"luch/internal/model"
)

// Hysteria servers that 0.3.1 could not parse (ordinary panel link parameters it did not
// know, e.g. security=tls from 3x-ui) were saved with one of these reasons. The saved record
// holds no original link, and the old parser may have dropped TLS, pin or obfuscation
// settings on the way, so such a server is never switched on from what was saved: its
// subscription is downloaded again by the new parser. A pasted link cannot be downloaded
// again: the person pastes it anew.
const (
	legacyHyGeneric = "Некорректные или неподдерживаемые параметры ссылки sing-box"
	legacyHy2Pin    = "Полный pin сертификата с параметрами sing-box не поддерживается"
	legacyHy1Xray   = "Поддерживается только Hysteria версии 2"

	// HyRefreshReason replaces the old reason until the subscription is downloaded again.
	HyRefreshReason = "Прошлая версия Luch не разобрала эту ссылку. Обновите подписку"
	// HyRepasteReason: a pasted link of that kind.
	HyRepasteReason = "Прошлая версия Luch не разобрала эту ссылку. Добавьте ссылку заново"
)

func isHyProtocol(p string) bool {
	switch strings.ToLower(p) {
	case "hysteria2", "hy2", "hysteria":
		return true
	}
	return false
}

// legacyHy: a saved server the old parser rejected for a reason the new one may not have.
func legacyHy(s model.Server) bool {
	p := strings.ToLower(s.Protocol)
	switch s.Unsupported {
	case legacyHyGeneric, HyRefreshReason:
		return isHyProtocol(p)
	case legacyHy2Pin:
		return p == "hysteria2" || p == "hy2"
	case legacyHy1Xray:
		return p == "hysteria"
	}
	return false
}

// markLegacyHy rewrites the reasons of such servers (what to do now) and returns the
// subscriptions to download again and the number of pasted ones.
func markLegacyHy(servers []model.Server) (subs []string, manual int) {
	for i := range servers {
		s := &servers[i]
		if !legacyHy(*s) {
			continue
		}
		if s.SubID == ManualSubID || s.SubID == "" {
			s.Unsupported = HyRepasteReason
			manual++
			continue
		}
		s.Unsupported = HyRefreshReason
		if !slices.Contains(subs, s.SubID) {
			subs = append(subs, s.SubID)
		}
	}
	return subs, manual
}

// reviveHy downloads the subscriptions again. Those that failed stay pending for one more
// try after the first successful connection (the subscription host may be reachable only
// through the VPN).
func (a *App) reviveHy(ids []string, why string) {
	for _, id := range ids {
		if a.bg != nil && a.bg.Err() != nil {
			return
		}
		_, err := a.UpdateSubscription(id)
		a.mu.Lock()
		if err == nil {
			delete(a.hyPending, id)
		}
		a.mu.Unlock()
		if err != nil {
			a.logf("подписка", "серверы Hysteria из прошлой версии: подписка не обновилась (%s): %v", why, err)
		} else {
			a.logf("подписка", "серверы Hysteria из прошлой версии: подписка обновлена (%s)", why)
		}
	}
}

// hyRetryAfterConnect hands out the pending subscriptions once per launch.
func (a *App) hyRetryAfterConnect() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hyRetried || len(a.hyPending) == 0 {
		return nil
	}
	a.hyRetried = true
	var ids []string
	for id := range a.hyPending {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// serverKey is how a server is recognised across a new download: the parser's ID is a
// digest of the whole record, so any parser change (a note, a field) changes it.
func serverKeys(s model.Server) (full, name string) {
	p := strings.ToLower(s.Protocol)
	if p == "hy2" {
		p = "hysteria2"
	}
	return strings.Join([]string{p, strings.ToLower(s.Address), strings.TrimSpace(s.Name), itoa(s.Port)}, "\x00"), strings.TrimSpace(s.Name)
}

func itoa(n int) string {
	if n == 0 {
		return ""
	}
	b := []byte{}
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

// remapIDs pairs old and new servers of one subscription whose ID changed: first by
// protocol, address, port and name, then by name alone; only one-to-one matches count, or
// equal counts of identical rows, paired in order.
func remapIDs(old, cur []model.Server) map[string]string {
	out := map[string]string{}
	newIDs := map[string]bool{}
	for _, s := range cur {
		newIDs[s.ID] = true
	}
	pair := func(key func(model.Server) string, ordered bool) {
		oc, nc := map[string][]string{}, map[string][]string{}
		for _, s := range old {
			if _, done := out[s.ID]; !done && !newIDs[s.ID] {
				if k := key(s); k != "" {
					oc[k] = append(oc[k], s.ID)
				}
			}
		}
		taken := map[string]bool{}
		for _, v := range out {
			taken[v] = true
		}
		for _, s := range cur {
			if !taken[s.ID] {
				if k := key(s); k != "" {
					nc[k] = append(nc[k], s.ID)
				}
			}
		}
		for k, o := range oc {
			// One-to-one, or (full key only) several identical rows on both sides, a
			// subscription listing one endpoint twice under one name: paired in order. By name
			// alone the endpoints may differ, so duplicates stay unpaired there.
			if n := nc[k]; len(o) == len(n) && (len(o) == 1 || ordered) {
				for i := range o {
					out[o[i]] = n[i]
				}
			}
		}
	}
	pair(func(s model.Server) string {
		if s.Address == "" {
			return "" // no endpoint: only the name pass, one-to-one
		}
		f, _ := serverKeys(s)
		return f
	}, true)
	pair(func(s model.Server) string { _, n := serverKeys(s); return n }, false)
	return out
}
