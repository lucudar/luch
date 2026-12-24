package app

import (
	"encoding/json"
	"slices"

	"luch/internal/model"
)

// Hysteria 1 was gated in links during 0.3.0 work with one of these reasons; 0.3.0 ships it
// as a trial instead. Servers saved under the gate keep the reason until the subscription is
// fetched again, so the saved ones are lifted here. Only these exact reasons are touched:
// a real parameter error stays.
var oldHy1Gates = []string{
	"Hysteria 1: поддержка временно отключена до проверки передачи больших пакетов",
	"Hysteria 1 пока не поддерживается: большие передачи зависают",
}

// Hy1TrialNote is the note links puts on every Hysteria 1 server.
const Hy1TrialNote = "Hysteria 1 работает в пробном режиме: большие передачи могут зависнуть"

func liftOldHy1Gate(servers []model.Server) int {
	n := 0
	for i := range servers {
		s := &servers[i]
		if s.Core != model.CoreSingbox || s.Protocol != "hysteria" || !slices.Contains(oldHy1Gates, s.Unsupported) {
			continue
		}
		if len(s.SingBox) == 0 || !json.Valid(s.SingBox) {
			continue
		}
		var o map[string]any
		if json.Unmarshal(s.SingBox, &o) != nil || o["type"] != "hysteria" {
			continue
		}
		s.Unsupported = ""
		if !slices.Contains(s.Notes, Hy1TrialNote) {
			s.Notes = append(s.Notes, Hy1TrialNote)
		}
		n++
	}
	return n
}
