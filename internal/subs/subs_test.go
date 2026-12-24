package subs

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"luch/internal/brand"
	"luch/internal/model"
)

const node = "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&type=tcp#Test"

func testServer(t *testing.T, fn http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(fn)
	t.Cleanup(s.Close)
	return s
}

func TestMetadataPriorityAndFallback(t *testing.T) {
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != brand.UserAgent() || r.Header.Get("X-Hwid") != "opt-in" {
			t.Error("request headers")
		}
		w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Заголовок")))
		w.Header().Set("Subscription-Userinfo", "upload=12; download=30; total=100; expire=1900000000")
		w.Header().Set("Routing", `{"Name":"header"}`)
		fmt.Fprintln(w, "#profile-title: body\n#support-url: https://support.example\n#homepage: https://web.example\n#profile-update-interval: 6\n#announce: base64:aGVsbG8=\n#subscription-userinfo: upload=999")
		fmt.Fprintln(w, "://routing/onadd/"+base64.StdEncoding.EncodeToString([]byte(`{"Name":"body"}`)))
		fmt.Fprintln(w, node)
	})
	sub, servers, profiles, err := Fetch(context.Background(), model.Subscription{URL: s.URL}, "opt-in")
	if err != nil {
		t.Fatal(err)
	}
	if sub.Name != "Заголовок" || sub.Announce != "hello" || sub.UpdateHours != 6 || sub.Used != 42 || sub.Total != 100 || sub.ExpiresAt != 1900000000 || sub.SupportURL != "https://support.example" || sub.WebURL != "https://web.example" {
		t.Fatalf("metadata: %+v", sub)
	}
	if sub.UpdatedAt == 0 || len(servers) != 1 || len(sub.ServerIDs) != 1 || servers[0].SubID != sub.ID {
		t.Fatal("identity/updated time")
	}
	if len(profiles) != 1 || profiles[0].Name != "header" {
		t.Fatalf("profiles: %+v", profiles)
	}
}

func TestHeaderAliasWinsOverBodyPrimary(t *testing.T) {
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Name", "alias")
		w.Header().Set("Homepage", "https://header.example")
		fmt.Fprintln(w, "#profile-title: body\n#profile-web-page-url: https://body.example\n"+node)
	})
	sub, _, _, err := Fetch(context.Background(), model.Subscription{URL: s.URL}, "")
	if err != nil || sub.Name != "alias" || sub.WebURL != "https://header.example" {
		t.Fatalf("%+v %v", sub, err)
	}
}

func TestIDsStableAndScoped(t *testing.T) {
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, base64.StdEncoding.EncodeToString([]byte(node+"\n"+node)))
	})
	a, aa, _, e := Fetch(context.Background(), model.Subscription{ID: "a", URL: s.URL}, "")
	_, ab, _, e2 := Fetch(context.Background(), model.Subscription{ID: "a", URL: s.URL}, "")
	_, b, _, e3 := Fetch(context.Background(), model.Subscription{ID: "b", URL: s.URL}, "")
	if e != nil || e2 != nil || e3 != nil {
		t.Fatalf("%v %v %v", e, e2, e3)
	}
	if len(aa) != 1 || aa[0].ID != ab[0].ID || aa[0].ID == b[0].ID || a.ServerIDs[0] != aa[0].ID {
		t.Fatal("unstable or unscoped IDs")
	}
}

func TestRedirectHWID(t *testing.T) {
	other := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hwid") != "" || r.Header.Get("Referer") != "" {
			t.Error("secret leaked across origins")
		}
		fmt.Fprintln(w, node)
	})
	var origin *httptest.Server
	origin = testServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "Custom/1" {
			t.Error("user agent")
		}
		if r.Header.Get("X-Hwid") != "private" {
			t.Error("HWID missing same origin")
		}
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/same", http.StatusFound)
		case "/same":
			http.Redirect(w, r, other.URL, http.StatusFound)
		}
	})
	_, _, _, err := Fetch(context.Background(), model.Subscription{URL: origin.URL, UserAgent: "Custom/1"}, "private")
	if err != nil {
		t.Fatal(err)
	}
}

func TestNoHWIDWithoutOptInAndRemoteRouting(t *testing.T) {
	var profileHits, subHits int
	profile := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		profileHits++
		if r.Header.Get("X-Hwid") != "" {
			t.Error("routing must not send HWID")
		}
		fmt.Fprint(w, `{"Name":"remote"}`)
	})
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		subHits++
		if r.Header.Get("X-Hwid") != "" {
			t.Error("HWID sent without opt-in")
		}
		w.Header().Set("Autorouting", "incy://autorouting/onadd/"+profile.URL)
		w.Header().Set("Support-Url", profile.URL+"/do-not-fetch")
		fmt.Fprint(w, node)
	})
	_, _, pp, err := Fetch(context.Background(), model.Subscription{URL: s.URL}, "")
	if err != nil || len(pp) != 1 || pp[0].SourceURL != profile.URL || pp[0].Name != "remote" || profileHits != 1 || subHits != 1 {
		t.Fatalf("%+v %v counts %d/%d", pp, err, profileHits, subHits)
	}
}

func TestBrokenRoutingPreserved(t *testing.T) {
	remote := testServer(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "provider-secret", 500) })
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Routing", remote.URL+"/private-token")
		fmt.Fprint(w, node)
	})
	sub, ss, pp, err := Fetch(context.Background(), model.Subscription{URL: s.URL}, "")
	if err == nil || sub.LastError != err.Error() || len(ss) != 1 || len(pp) != 1 || pp[0].SourceURL != remote.URL+"/private-token" || len(pp[0].Raw) != 0 {
		t.Fatalf("%+v %+v %v", ss, pp, err)
	}
	if strings.Contains(err.Error(), "private-token") || strings.Contains(err.Error(), "provider-secret") {
		t.Fatal("secret in error")
	}
}

func TestPlainDeepLinks(t *testing.T) {
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "token=a%2Fb" {
			t.Errorf("inner query corrupted: %q", r.URL.RawQuery)
		}
		fmt.Fprint(w, node)
	})
	target := s.URL + "?token=a%2Fb"
	for _, link := range []string{"happ://add/" + target, "incy://add/?url=" + url.QueryEscape(target), "incy://add/" + url.PathEscape(target)} {
		_, _, _, err := Fetch(context.Background(), model.Subscription{URL: link}, "")
		if err != nil {
			t.Errorf("%v", err)
		}
	}
	for _, link := range []string{"incy://crypt1/not-a-real-ciphertext", "happ://crypt/fake", "file:///etc/passwd", "happ://add/happ://add/happ://add/happ://add/happ://add/" + target} {
		_, _, _, err := Fetch(context.Background(), model.Subscription{URL: link}, "")
		if err == nil {
			t.Error("accepted unsupported link")
		}
	}
}

func TestFailuresAreBoundedAndSanitized(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"status", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "PRIVATE BODY", 403) }},
		{"length", func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Length", fmt.Sprint(maxBody+1)) }},
		{"stream", func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			fmt.Fprint(w, strings.Repeat("x", maxBody+1))
		}},
		{"redirect-loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.String(), 302) }},
		{"bad-redirect", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "file:///private-token")
			w.WriteHeader(302)
		}},
		{"invalid-content", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "not a server PRIVATE BODY") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := testServer(t, tc.handler)
			sub, _, _, err := Fetch(context.Background(), model.Subscription{URL: s.URL + "/private-token"}, "")
			if err == nil || sub.LastError != err.Error() {
				t.Fatalf("%+v %v", sub, err)
			}
			if strings.Contains(err.Error(), "private-token") || strings.Contains(err.Error(), "PRIVATE BODY") || strings.Contains(err.Error(), s.URL) {
				t.Fatal("secret leaked")
			}
		})
	}
}

func TestContextAndTLS(t *testing.T) {
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, _, err := Fetch(ctx, model.Subscription{URL: s.URL}, "")
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("context not honored")
	}
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, node) }))
	defer tlsServer.Close()
	_, _, _, err = Fetch(context.Background(), model.Subscription{URL: tlsServer.URL}, "")
	if err == nil {
		t.Fatal("accepted untrusted TLS certificate")
	}
}

func TestRoutingBoundedAndNoRecursiveRequests(t *testing.T) {
	var hits int
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprintln(w, node)
		for i := 0; i < maxProfiles+1; i++ {
			fmt.Fprintln(w, `://routing/onadd/eyJOYW1lIjoiaW5saW5lIn0=`)
		}
	})
	_, _, pp, err := Fetch(context.Background(), model.Subscription{URL: s.URL}, "")
	if err == nil || len(pp) != maxProfiles || hits != 1 {
		t.Fatalf("profiles=%d hits=%d err=%v", len(pp), hits, err)
	}
}

func TestBodyMetadataAndInlineProfile(t *testing.T) {
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		body := "#subscription-name: fallback\n#subscription-userinfo: upload=2;download=3;total=0;expire=0\n#routing: " + base64.RawURLEncoding.EncodeToString([]byte(`{"Name":"local"}`)) + "\n" + node
		fmt.Fprint(w, base64.RawStdEncoding.EncodeToString([]byte(body)))
	})
	sub, _, pp, err := Fetch(context.Background(), model.Subscription{URL: s.URL, LastError: "old"}, "")
	if err != nil || sub.Name != "fallback" || sub.Used != 5 || sub.Total != 0 || sub.ExpiresAt != 0 || sub.LastError != "" || len(pp) != 1 || pp[0].Name != "local" || pp[0].SourceURL != "" {
		t.Fatalf("%+v %+v %v", sub, pp, err)
	}
}

func TestFilenameFallbackAndInvalidMetadata(t *testing.T) {
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="Provider.txt"`)
		w.Header().Set("Profile-Update-Interval", "-9")
		w.Header().Set("Support-Url", "javascript:alert(1)")
		w.Header().Set("Subscription-Userinfo", "upload=9223372036854775807;download=90;total=-1")
		fmt.Fprint(w, node)
	})
	sub, _, _, err := Fetch(context.Background(), model.Subscription{URL: s.URL, UpdateHours: 8}, "")
	if err != nil || sub.Name != "Provider" || sub.UpdateHours != 8 || sub.SupportURL != "" || sub.Used != 9223372036854775807 || sub.Total != 0 {
		t.Fatalf("%+v %v", sub, err)
	}
}

func TestMalformedProfileExplicitError(t *testing.T) {
	s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Routing", "not-json-private-secret")
		fmt.Fprint(w, node)
	})
	sub, ss, pp, err := Fetch(context.Background(), model.Subscription{URL: s.URL}, "")
	if err == nil || len(ss) != 1 || len(pp) != 1 || sub.LastError == "" || strings.Contains(err.Error(), "private-secret") {
		t.Fatalf("%+v %+v %v", ss, pp, err)
	}
}

func TestHWIDNotSentToSameOriginProfile(t *testing.T) {
	var server *httptest.Server
	server = testServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/profile" {
			if r.Header.Get("X-Hwid") != "" {
				t.Error("profile received HWID")
			}
			fmt.Fprint(w, `{"Name":"same origin"}`)
			return
		}
		if r.Header.Get("X-Hwid") != "private" {
			t.Error("subscription missing HWID")
		}
		w.Header().Set("Routing", server.URL+"/profile")
		fmt.Fprint(w, node)
	})
	_, _, _, err := Fetch(context.Background(), model.Subscription{URL: server.URL}, "private")
	if err != nil {
		t.Fatal(err)
	}
}
