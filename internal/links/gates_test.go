package links_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"luch/internal/model"
)

const hy1TrialNote = "Hysteria 1 работает в пробном режиме: большие передачи могут зависнуть"

func parsedUsable(s model.Server) bool {
	return s.Unsupported == ""
}

func TestHY1TrialSupportPreservesDataAndWarnings(t *testing.T) {
	for name, text := range singFixtures() {
		s := one(t, text)
		if s.Protocol != "hysteria" {
			continue
		}
		if s.Unsupported != "" || s.Core != "singbox" || !json.Valid(s.SingBox) || s.Address == "" || s.Port == 0 {
			t.Fatalf("HY1 trial support lost parsed data for %s", name)
		}
		for _, input := range []string{text, b64(text)} {
			server := one(t, input)
			count := 0
			for _, note := range server.Notes {
				if note == hy1TrialNote {
					count++
				}
			}
			if server.Unsupported != "" || count != 1 {
				t.Fatalf("HY1 trial warning missing or duplicated for %s", name)
			}
		}
	}
	if s := one(t, "hysteria://example.test:443?protocol=faketcp"); s.Unsupported == "" {
		t.Fatal("trial mode accepted an unsupported HY1 option")
	}
	s := one(t, singFixtures()["HY1 defaults"])
	if !slices.Contains(s.Notes, hy1TrialNote) || !strings.Contains(strings.Join(s.Notes, "\n"), "запасные 20 Мбит/с вверх и 50 Мбит/с вниз") {
		t.Fatal("trial warning replaced the conservative speed fallback warning")
	}
	s = one(t, `{"outbounds":[`+singFixtures()["HY1 JSON"]+`]}`)
	if s.Unsupported != "" || !slices.Contains(s.Notes, hy1TrialNote) {
		t.Fatal("full sing-box JSON lost HY1 trial warning")
	}
}

func TestNaiveBuildGatePreservesParsedData(t *testing.T) {
	const reason = "Naive в этой сборке не поддерживается"
	for _, text := range []string{
		"naive+https://user:private-password@example.test:443?sni=edge.test",
		`{"type":"naive","server":"example.test","server_port":443,"username":"user","password":"private-password","tls":{"enabled":true,"server_name":"edge.test"}}`,
		`{"outbounds":[{"type":"naive","server":"example.test","server_port":443,"username":"user","password":"private-password","tls":{"enabled":true,"server_name":"edge.test"}}]}`,
	} {
		for _, wrapped := range []bool{false, true} {
			fixture := text
			if wrapped {
				fixture = b64(text)
			}
			s := one(t, fixture)
			if s.Unsupported != reason || s.Protocol != "naive" || s.Core != "singbox" ||
				!json.Valid(s.SingBox) || s.Address != "example.test" || s.Port != 443 {
				t.Fatal("Naive must stay visible with parsed metadata and the build limitation")
			}
			out := object(t, s.SingBox)
			if out["username"] != "user" || out["password"] != "private-password" {
				t.Fatal("Naive gate lost imported credentials")
			}
		}
	}
	// Preserve a more specific malformed-input reason rather than masking it.
	s := one(t, `{"type":"naive","server":"example.test","server_port":443,"username":"user","password":"private-password","tls":{"enabled":true,"certificate_path":"private-file"}}`)
	if s.Unsupported == "" || s.Unsupported == reason {
		t.Fatal("build gate masked an unsafe provider field")
	}
}
