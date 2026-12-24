package app

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/model"
	"luch/internal/sysproxy"
)

const remoteProfile = `{"Name":"Удалённый тест","GlobalProxy":"true","DirectSites":["domain:ru"],"DomainStrategy":"AsIs"}`

func newTestApp(t *testing.T, hc *http.Client) *App {
	t.Helper()
	a, err := New(Options{DataDir: filepath.Join(t.TempDir(), "d"), CoreDir: t.TempDir(), Deps: RealDeps(),
		SysProxy: noSys{}, HTTPClient: hc, NetworkID: func() string { return "n" }})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

type noSys struct{}

func (noSys) Set(sysproxy.Config) error { return nil }
func (noSys) Restore() error            { return nil }
func (noSys) Recover() error            { return nil }

func TestImportProfileLinkIsDownloadedBeforeSaving(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/p/SECRETKEY":
			w.Write([]byte(remoteProfile))
		case "/redir":
			http.Redirect(w, r, "/p/SECRETKEY", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a := newTestApp(t, srv.Client())

	p, err := a.ImportProfile("happ://routing/onadd/" + srv.URL + "/redir")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if len(p.Raw) == 0 || p.Name != "Удалённый тест" || p.SourceURL == "" {
		t.Fatalf("profile not resolved: %+v", p)
	}
	found := false
	for _, q := range a.ListProfiles() {
		if q.ID == p.ID && len(q.Raw) > 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("resolved profile not saved")
	}

	// A failing link is not saved and its error does not repeat the URL.
	before := len(a.ListProfiles())
	_, err = a.ImportProfile("happ://autorouting/onadd/" + srv.URL + "/missing/SECRETKEY")
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "SECRETKEY") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("error leaks the URL: %v", err)
	}
	if len(a.ListProfiles()) != before {
		t.Fatal("failed profile was saved")
	}
	// Plain http is refused.
	if _, err := a.ImportProfile("happ://routing/onadd/http://127.0.0.1:1/p/SECRETKEY"); err == nil || strings.Contains(err.Error(), "SECRETKEY") {
		t.Fatalf("http profile: %v", err)
	}
}

func TestImportProfileRedirectToHTTPRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(remoteProfile)) }))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/p/SECRETKEY", http.StatusFound)
	}))
	defer srv.Close()
	a := newTestApp(t, srv.Client())
	_, err := a.ImportProfile(srv.URL + "/start/SECRETKEY")
	if err == nil || !strings.Contains(err.Error(), "https") || strings.Contains(err.Error(), "SECRETKEY") {
		t.Fatalf("want https-only refusal without the URL, got %v", err)
	}
}

func TestUnreachableProfileErrorHasNoURL(t *testing.T) {
	a := newTestApp(t, &http.Client{})
	_, err := a.ImportProfile("https://127.0.0.1:1/routing/SECRETKEY")
	if err == nil || strings.Contains(err.Error(), "SECRETKEY") {
		t.Fatalf("got %v", err)
	}
	for _, l := range a.GetLogs(0) {
		if strings.Contains(l, "SECRETKEY") {
			t.Fatalf("log leaks: %s", l)
		}
	}
	_ = model.RoutingProfile{}
}
