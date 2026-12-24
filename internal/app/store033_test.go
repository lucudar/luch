package app

import (
	"testing"

	"luch/internal/model"
)

// A subscription lists one endpoint twice under one name; a refresh changes both IDs (a new
// parser): favorites and the selected server follow, in subscription order.
func TestRemapDuplicateRows(t *testing.T) {
	row := func(id string) model.Server {
		return model.Server{ID: id, Protocol: "vless", Address: "vpn.luch-lab.example", Port: 443, Name: "DE"}
	}
	old := []model.Server{row("o1"), row("o2"), {ID: "o3", Protocol: "trojan", Address: "t.luch-lab.example", Port: 443, Name: "NL"}}
	cur := []model.Server{row("n1"), row("n2"), {ID: "n3", Protocol: "trojan", Address: "t.luch-lab.example", Port: 443, Name: "NL"}}
	m := remapIDs(old, cur)
	if m["o1"] != "n1" || m["o2"] != "n2" || m["o3"] != "n3" {
		t.Fatalf("remap %v", m)
	}
	// Unequal counts stay unpaired (no guessing).
	m = remapIDs([]model.Server{row("o1"), row("o2")}, []model.Server{row("n1")})
	if _, ok := m["o1"]; ok {
		t.Fatalf("unequal counts paired: %v", m)
	}
}

func newStoreApp(t *testing.T) *App {
	t.Helper()
	a, err := New(Options{DataDir: t.TempDir(), Deps: RealDeps(), SysProxy: &fakeSys{}, NetworkID: func() string { return "lab" }})
	if err != nil {
		t.Fatal(err)
	}
	if err := Startup(a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Shutdown(a) })
	return a
}

// A link an older parser saved as unsupported (ID = hash of the link line), pasted again
// and now supported: one record, in place, favorites and selection follow.
func TestReimportFormerlyUnsupportedLink(t *testing.T) {
	a := newStoreApp(t)
	link := "vless://" + testUUID + "@vpn.luch-lab.example:443?type=tcp&security=tls&sni=vpn.luch-lab.example&encryption=none#DE"
	oldID := lineDigest(link)
	a.mu.Lock()
	a.st.Subscriptions = append(a.st.Subscriptions, model.Subscription{ID: ManualSubID, Name: "Вручную", ServerIDs: []string{oldID}})
	a.st.Servers = append(a.st.Servers, model.Server{ID: oldID, SubID: ManualSubID, Protocol: "vless", Unsupported: "старый разбор"})
	a.st.Settings.Favorites = []string{oldID}
	a.st.Settings.ServerID = oldID
	a.mu.Unlock()
	ss, err := a.ImportText(link)
	if err != nil || len(ss) != 1 || ss[0].Unsupported != "" {
		t.Fatalf("import %v %+v", err, ss)
	}
	all := a.ListServers(ManualSubID)
	if len(all) != 1 || all[0].ID != ss[0].ID || all[0].Unsupported != "" {
		t.Fatalf("manual servers %+v", all)
	}
	subs := a.ListSubscriptions()
	for _, s := range subs {
		if s.ID == ManualSubID && (len(s.ServerIDs) != 1 || s.ServerIDs[0] != ss[0].ID) {
			t.Fatalf("manual sub ids %v", s.ServerIDs)
		}
	}
	st := a.GetSettings()
	if st.ServerID != ss[0].ID || len(st.Favorites) != 1 || st.Favorites[0] != ss[0].ID {
		t.Fatalf("refs %+v", st)
	}
	// Pasted once more: still one record.
	if _, err := a.ImportText(link); err != nil || len(a.ListServers(ManualSubID)) != 1 {
		t.Fatalf("again: %v %d", err, len(a.ListServers(ManualSubID)))
	}
	// An old unsupported record with full fields (gated by protocol), same endpoint and name.
	link2 := "trojan://secret@t.luch-lab.example:443?security=tls&sni=t.luch-lab.example#NL"
	a.mu.Lock()
	a.st.Servers = append(a.st.Servers, model.Server{ID: "old-full", SubID: ManualSubID, Protocol: "trojan", Address: "t.luch-lab.example", Port: 443, Name: "NL", Unsupported: "закрыто"})
	for i := range a.st.Subscriptions {
		if a.st.Subscriptions[i].ID == ManualSubID {
			a.st.Subscriptions[i].ServerIDs = append(a.st.Subscriptions[i].ServerIDs, "old-full")
		}
	}
	a.mu.Unlock()
	ss, err = a.ImportText(link2)
	if err != nil || len(ss) != 1 || ss[0].Unsupported != "" {
		t.Fatalf("import2 %v %+v", err, ss)
	}
	if n := len(a.ListServers(ManualSubID)); n != 2 {
		t.Fatalf("manual servers %d, want 2", n)
	}
}
