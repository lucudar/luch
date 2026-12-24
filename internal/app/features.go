package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"luch/internal/linkreg"
	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/qrimport"
	"luch/internal/sites"
	"luch/internal/usage"
)

// EventImportRequest asks the person to confirm a link that came from outside (browser,
// second start). Nothing is added before ConfirmImport(id, true).
const EventImportRequest = "import-request"

type pendingImport struct {
	link string
	kind string
	at   time.Time
}

type imports struct {
	mu      sync.Mutex
	pending map[string]pendingImport
}

// RequestImport classifies a link from outside and asks the person (event import-request).
// The event carries only the kind and the host, never the full link.
func (a *App) RequestImport(link string) error {
	kind, host, err := linkreg.Classify(link)
	if err != nil {
		a.logf("app", "ссылка из браузера отклонена: %v", err)
		return err
	}
	id := prober.RandomToken(8)
	a.imp.mu.Lock()
	if a.imp.pending == nil {
		a.imp.pending = map[string]pendingImport{}
	}
	for k, p := range a.imp.pending {
		if time.Since(p.at) > 30*time.Minute {
			delete(a.imp.pending, k)
		}
	}
	a.imp.pending[id] = pendingImport{link: link, kind: kind, at: time.Now()}
	a.imp.mu.Unlock()
	a.logf("app", "ссылка из браузера (%s, %s): жду подтверждения", kind, nameOr(host, "без адреса"))
	a.opt.Emit(EventImportRequest, model.ImportRequest{ID: id, Kind: kind, Host: host})
	return nil
}

// ConfirmImport adds (accept) or drops a link announced by import-request.
func (a *App) ConfirmImport(id string, accept bool) error {
	a.imp.mu.Lock()
	p, ok := a.imp.pending[id]
	delete(a.imp.pending, id)
	a.imp.mu.Unlock()
	if !ok {
		return errors.New("запрос на добавление устарел, откройте ссылку ещё раз")
	}
	if !accept {
		a.logf("app", "ссылка из браузера отклонена человеком")
		return nil
	}
	return a.importLink(p.kind, p.link)
}

func (a *App) importLink(kind, link string) error {
	if kind == "profile" {
		_, err := a.ImportProfile(link)
		return err
	}
	_, err := a.ImportText(link)
	return err
}

// ImportImage reads a QR code from a picture (data: URL) and imports what it holds. The
// person chose the picture, so no extra confirmation is asked.
func (a *App) ImportImage(dataURL string) ([]model.Server, error) {
	text, err := qrimport.Decode(dataURL)
	if err != nil {
		return nil, err
	}
	if kind, _, cerr := linkreg.Classify(text); cerr == nil && kind == "profile" {
		_, err := a.ImportProfile(text)
		return nil, err
	}
	return a.ImportText(text)
}

// ProbeServer checks one server with real traffic.
func (a *App) ProbeServer(id string) (model.Probe, error) {
	for _, s := range a.servers("") {
		if s.ID == id {
			if s.Unsupported != "" {
				return model.Probe{}, errors.New("сервер не поддерживается: " + s.Unsupported)
			}
			return a.probe(a.ctx(), []model.Server{s})[0], nil
		}
	}
	return model.Probe{}, errors.New("сервер не найден, обновите подписку")
}

// CheckSites opens well-known sites through the current server.
func (a *App) CheckSites() ([]model.SiteCheck, error) {
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c == nil {
		return nil, errors.New("сначала подключитесь: сайты проверяются через текущий сервер")
	}
	dial := sites.SOCKSDialer(fmt.Sprintf("127.0.0.1:%d", c.socksPort), c.user, c.pass)
	ctx, cancel := context.WithTimeout(c.ctx, 40*time.Second)
	defer cancel()
	res := sites.Check(ctx, dial, sites.Default(), sites.Options{})
	ok := 0
	for _, r := range res {
		if r.State == "ok" || r.State == "slow" {
			ok++
		}
	}
	a.logf("app", "проверка сайтов: открываются %d из %d", ok, len(res))
	return res, nil
}

// GetUsage returns traffic through the VPN for the last days (oldest first).
func (a *App) GetUsage(days int) []model.UsageDay {
	if days <= 0 || days > 400 {
		days = 30
	}
	if a.usage == nil {
		return make([]model.UsageDay, 0)
	}
	return a.usage.Days(days, time.Now())
}

func (a *App) openUsage() {
	b, err := usage.Open(filepath.Join(a.store.Dir(), "usage.json"))
	if err != nil {
		a.logf("app", "статистика трафика: %v", err)
	}
	a.usage = b
}
