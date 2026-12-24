package app

import (
	"encoding/json"
	"testing"

	"luch/internal/model"
)

func TestLiftOldHy1Gate(t *testing.T) {
	ob := json.RawMessage(`{"type":"hysteria","server":"example.test","server_port":443,"auth_str":"x","up_mbps":20,"down_mbps":50}`)
	servers := []model.Server{
		{ID: "a", Core: model.CoreSingbox, Protocol: "hysteria", SingBox: ob, Unsupported: oldHy1Gates[0]},
		{ID: "b", Core: model.CoreSingbox, Protocol: "hysteria", SingBox: ob, Unsupported: oldHy1Gates[1], Notes: []string{Hy1TrialNote}},
		// A real parameter error stays.
		{ID: "c", Core: model.CoreSingbox, Protocol: "hysteria", SingBox: ob, Unsupported: "Некорректные или неподдерживаемые параметры ссылки sing-box"},
		// No usable outbound: stays gated.
		{ID: "d", Core: model.CoreSingbox, Protocol: "hysteria", Unsupported: oldHy1Gates[1]},
		// Naive keeps its gate.
		{ID: "e", Core: model.CoreSingbox, Protocol: "naive", SingBox: json.RawMessage(`{"type":"naive"}`), Unsupported: "Naive в этой сборке не поддерживается"},
	}
	if n := liftOldHy1Gate(servers); n != 2 {
		t.Fatalf("lifted %d, want 2", n)
	}
	for _, s := range servers[:2] {
		if s.Unsupported != "" || len(s.Notes) != 1 || s.Notes[0] != Hy1TrialNote {
			t.Fatalf("%s: unsupported=%q notes=%v", s.ID, s.Unsupported, s.Notes)
		}
	}
	for _, s := range servers[2:] {
		if s.Unsupported == "" {
			t.Fatalf("%s must stay unsupported", s.ID)
		}
	}
}
