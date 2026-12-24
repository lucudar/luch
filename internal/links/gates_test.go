package links_test

import (
	"encoding/json"
	"testing"

	"luch/internal/model"
)

const hy1InterimReason = "Hysteria 1: поддержка временно отключена до проверки передачи больших пакетов"

// Syntax/schema tests intentionally inspect the parsed HY1 outbound while its
// separate runtime release-acceptance gate prevents app use.
func parsedUsable(s model.Server) bool {
	return s.Unsupported == "" || s.Protocol == "hysteria" && s.Unsupported == hy1InterimReason
}

func TestHY1InterimTrafficGatePreservesParsedData(t *testing.T) {
	for name, text := range singFixtures() {
		s := one(t, text)
		if s.Protocol != "hysteria" {
			continue
		}
		if s.Unsupported != hy1InterimReason || s.Core != "singbox" || !json.Valid(s.SingBox) || s.Address == "" || s.Port == 0 {
			t.Fatalf("HY1 temporary gate lost parsed data for %s", name)
		}
	}
	if s := one(t, "hysteria://example.test:443?protocol=faketcp"); s.Unsupported == hy1InterimReason {
		t.Fatal("gate hid malformed/unsupported HY1 option")
	}
}
