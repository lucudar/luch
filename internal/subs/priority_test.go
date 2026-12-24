package subs

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"

	"luch/internal/model"
)

func TestAutoroutingPriority(t *testing.T) {
	for _, headerAuto := range []bool{false, true} {
		s := testServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Routing", `{"Name":"header-static"}`)
			if headerAuto {
				w.Header().Set("Autorouting", `{"Name":"header-auto"}`)
			}
			fmt.Fprintln(w, "://autorouting/onadd/"+base64.StdEncoding.EncodeToString([]byte(`{"Name":"body-auto"}`)))
			fmt.Fprintln(w, "://routing/onadd/"+base64.StdEncoding.EncodeToString([]byte(`{"Name":"body-static"}`)))
			fmt.Fprintln(w, node)
		})
		_, _, profiles, err := Fetch(context.Background(), model.Subscription{URL: s.URL}, "")
		if err != nil {
			t.Fatal(err)
		}
		want := "body-auto"
		if headerAuto {
			want = "header-auto"
		}
		if len(profiles) != 2 || profiles[0].Name != want || profiles[1].Name != "header-static" {
			t.Fatalf("wrong routing priority: %+v", profiles)
		}
	}
}
