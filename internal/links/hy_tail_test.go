package links_test

import (
	"bytes"
	"encoding/json"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"luch/internal/model"
	"luch/internal/singconf"
	"luch/internal/xrayconf"
)

// These are parser regressions, not guesses about a provider's actual values.
// Every rejected entry must remain visible and name only its parameter.
func TestHysteriaTailSemantics(t *testing.T) {
	type testCase struct {
		name, query, bad, note, sni string
	}
	cases := []testCase{
		{"regression-header-none", "type=tcp&headerType=none", "", "", ""},
		{"header-nonempty", "headerType=http", "headerType", "", ""},
		{"header-empty", "headerType=", "", "", ""},
		{"regression-mport-alias", "mport=20000-30000&mportHopInt=30", "", "", ""},
		{"mport-alias-duration", "ports=20000-30000&mportHopInt=30s", "", "", ""},
		{"mport-alias-orphan", "mportHopInt=30", "", "mportHopInt", ""},
		{"mport-alias-zero", "mport=20000-30000&mportHopInt=0", "mportHopInt|hopInterval|hop-interval", "", ""},
		{"mport-alias-too-fast", "mport=20000-30000&mportHopInt=1", "mportHopInt|hopInterval|hop-interval", "", ""},
		{"mport-alias-malformed", "mport=20000-30000&mportHopInt=broken", "mportHopInt|hopInterval|hop-interval", "", ""},
		{"mport-alias-conflict", "mport=20000-30000&mportHopInt=30&hop-interval=15", "mportHopInt|hopInterval|hop-interval", "", ""},
		{"mport-alias-equal", "mport=20000-30000&mportHopInt=30&hop-interval=30s", "", "", ""},
		{"enable-tls-neutral", "enable_tls=true", "", "", ""},
		{"enable-tls-unsafe", "enable_tls=false", "enable_tls", "", ""},
		{"disable-sni-zero", "disable_sni=0", "", "", ""},
		{"disable-sni-false", "disable_sni=false", "", "", ""},
		{"disable-sni-unsafe", "disable_sni=true", "disable_sni", "", ""},
		{"disable-sni-one", "disable_sni=1", "disable_sni", "", ""},
		{"mux-zero", "mux=0", "", "", ""},
		{"mux-false", "mux=false", "", "", ""},
		{"mux-true", "mux=true", "mux", "", ""},
		{"mux-one", "mux=1", "mux", "", ""},
		{"quic-neutral", "quicSecurity=none", "", "", ""},
		{"quic-nonempty", "quicSecurity=aes-128-gcm", "quicSecurity", "", ""},
		{"mode-neutral", "mode=auto", "", "", ""},
		{"mode-nonempty", "mode=manual", "mode", "", ""},
		{"obfs-explicitly-off", "obfs=none&obfs-password=unused-mask-password", "", "", ""},
		{"obfs-password-without-method", "obfs-password=unused-mask-password", "obfs-password|obfs", "", ""},
	}
	for _, key := range []string{"fastopen", "fast-open"} {
		for _, value := range []string{"0", "1", "true", "false"} {
			cases = append(cases, testCase{key + "-" + value, key + "=" + value, "", "", ""})
		}
		cases = append(cases, testCase{key + "-invalid", key + "=yes", key, "", ""})
	}
	for _, value := range []string{"udp", "tcp"} {
		cases = append(cases, testCase{"network-" + value, "network=" + value, "", "", ""})
	}
	cases = append(cases, testCase{"network-unsupported", "network=ws", "network", "", ""})
	for _, key := range []string{
		"fingerprintsha256", "peerfingerprint", "securitylevel", "sha256", "spki", "publickeysha256",
		"Finger-Print-SHA256", "Public-Key-Sha256", "my-HASH-policy",
	} {
		cases = append(cases,
			testCase{"regression-untrusted-" + key, "insecure=1&" + key + "=private-trust-value", key, "", ""},
			testCase{"empty-" + key, key + "=", "", "", ""},
		)
	}
	cases = append(cases,
		testCase{"fp-is-certificate-hash", "insecure=1&fp=" + strings.Repeat("ab", 32), "fp", "", ""},
		testCase{"fp-is-utls-name", "fp=chrome", "", "", ""},
	)
	for _, key := range []string{"sni", "SNI", "peer", "PEER", "serverName", "servername", "server-name", "SeRvEr-NaMe"} {
		cases = append(cases,
			testCase{"sni-alias-" + key, key + "=edge.test", "", "", "edge.test"},
			testCase{"sni-conflict-" + key, key + "=edge.test&pe-er=other.test", "sni|SNI|peer|PEER|serverName|servername|server-name|SeRvEr-NaMe|pe-er", "", ""},
		)
	}
	cases = append(cases, testCase{"sni-aliases-equal", "sni=edge.test&SERVER-NAME=edge.test&Peer=edge.test", "", "", "edge.test"})
	for _, scheme := range []string{"hy2", "hysteria"} {
		for _, format := range []string{"URI", "ClashJSON", "ClashYAML"} {
			for _, tc := range cases {
				if scheme == "hysteria" && tc.name == "obfs-password-without-method" {
					continue // HY1 permits an implicit XPlus password.
				}
				q, err := url.ParseQuery(tc.query)
				if err != nil {
					t.Fatal(err)
				}
				if format != "URI" {
					// Clash's type selects the protocol, unlike the URI
					// transport hint. HY1 native Clash obfs is a password.
					q.Del("type")
					if scheme == "hysteria" && q.Has("obfs") {
						continue
					}
				}
				t.Run(scheme+"/"+format+"/"+tc.name, func(t *testing.T) {
					s := one(t, hysteriaParameterFixture(scheme, format, q))
					if tc.bad != "" {
						ok := false
						for _, key := range strings.Split(tc.bad, "|") {
							ok = ok || strings.HasPrefix(s.Unsupported, "Параметр "+key+":")
						}
						if !ok {
							t.Fatalf("missing named rejection: %q", s.Unsupported)
						}
						if strings.Contains(s.Unsupported, "private-trust-value") || strings.Contains(s.Unsupported, strings.Repeat("ab", 32)) {
							t.Fatal("rejection exposed a parameter value")
						}
						return
					}
					if s.Unsupported != "" {
						t.Fatalf("neutral or canonical alias rejected: %s", s.Unsupported)
					}
					if s.Security != "tls" {
						t.Fatalf("neutral parameter changed trust: %s", s.Security)
					}
					if tc.note != "" && !strings.Contains(strings.Join(s.Notes, "\n"), "Параметр "+tc.note+":") {
						t.Fatal("ignored performance alias lacks a named note")
					}
					raw := s.Outbound
					if scheme == "hysteria" {
						raw = s.SingBox
					}
					out := object(t, raw)
					if tc.sni != "" {
						got := ""
						if scheme == "hysteria" {
							got, _ = out["tls"].(map[string]any)["server_name"].(string)
						} else {
							got, _ = out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["serverName"].(string)
						}
						if got != tc.sni {
							t.Fatalf("SNI alias lost: got %q", got)
						}
					}
					if strings.HasPrefix(tc.name, "mport-alias-") || tc.name == "regression-mport-alias" {
						if q.Has("mport") || q.Has("ports") {
							if scheme == "hysteria" {
								if out["hop_interval"] != "30s" || out["server_ports"] == nil {
									t.Fatal("active HY1 hopping alias lost")
								}
							} else if !strings.Contains(string(raw), `"interval":30`) {
								t.Fatal("active HY2 hopping alias lost")
							}
						}
					}
					if tc.name == "obfs-explicitly-off" && strings.Contains(string(raw), "unused-mask-password") {
						t.Fatal("explicitly disabled mask was still configured")
					}
				})
			}
		}
	}
}

func TestHysteriaTailTypedClashControls(t *testing.T) {
	for _, kind := range []string{"hysteria", "hysteria2"} {
		for _, tc := range []struct {
			key   string
			value bool
			bad   bool
		}{
			{"fastopen", true, false}, {"fastopen", false, false},
			{"fast-open", true, false}, {"fast-open", false, false},
			{"enable_tls", true, false}, {"enable_tls", false, true},
			{"disable_sni", false, false}, {"disable_sni", true, true},
			{"mux", false, false}, {"mux", true, true},
		} {
			t.Run(kind+"/"+tc.key+"/"+strconv.FormatBool(tc.value), func(t *testing.T) {
				p := map[string]any{"type": kind, "server": "example.test", "port": 443, "password": "password", tc.key: tc.value}
				b, _ := json.Marshal(map[string]any{"proxies": []any{p}})
				s := one(t, string(b))
				if tc.bad != (s.Unsupported != "") {
					t.Fatalf("typed control changed meaning: %s", s.Unsupported)
				}
			})
		}
	}
}

// No sockets or core processes: aliases must produce the canonical outbound
// and the exact same generated adapter/main configs in both application modes.
func TestHY1TailAliasesCanonicalEquivalence(t *testing.T) {
	type pair struct{ alias, canonical string }
	var pairs []pair
	for _, key := range []string{"SNI", "peer", "PEER", "serverName", "servername", "server-name", "SeRvEr-NaMe"} {
		pairs = append(pairs, pair{key + "=edge.test", "sni=edge.test"})
	}
	for _, query := range []string{
		"type=tcp&headerType=none",
		"fastopen=true", "fastopen=false", "fast-open=true", "fast-open=false",
		"network=udp", "network=tcp", "enable_tls=true",
		"disable_sni=0", "disable_sni=false", "mux=0", "mux=false",
		"quicSecurity=none", "mode=auto", "obfs=none&obfs-password=unused-mask-password",
		"mportHopInt=30",
	} {
		pairs = append(pairs, pair{"sni=edge.test&" + query, "sni=edge.test"})
	}
	pairs = append(pairs,
		pair{"servername=edge.test&mport=20000-30000&mportHopInt=30", "sni=edge.test&mport=20000-30000&hopInterval=30"},
		pair{"servername=edge.test&ports=20000-30000&mportHopInt=30s", "sni=edge.test&ports=20000-30000&hop-interval=30s"},
	)
	for _, p := range pairs {
		t.Run(p.alias, func(t *testing.T) {
			base := "hysteria://own-offline-password@example.test:443?"
			alias, canonical := one(t, base+p.alias), one(t, base+p.canonical)
			if alias.Unsupported != "" || canonical.Unsupported != "" {
				t.Fatalf("canonical equivalence requires supported rows: %s / %s", alias.Unsupported, canonical.Unsupported)
			}
			a, c := alias, canonical
			// IDs include source-normalization metadata, and ignored option
			// notes deliberately name the original alias. Neither changes
			// the executable peer or generated application configuration.
			a.ID, c.ID, a.Name, c.Name, a.Notes, c.Notes = "", "", "", "", nil, nil
			if !reflect.DeepEqual(a, c) {
				t.Fatal("parsed executable server differs from its canonical form")
			}
			for _, mode := range []string{"proxy", "tun"} {
				aliasAdapter, aliasMain := hy1AliasConfigs(t, alias, mode)
				canonicalAdapter, canonicalMain := hy1AliasConfigs(t, canonical, mode)
				if !bytes.Equal(aliasAdapter, canonicalAdapter) || !bytes.Equal(aliasMain, canonicalMain) {
					t.Fatalf("%s generated adapter/main config differs from canonical form", mode)
				}
			}
		})
	}
}

func hy1AliasConfigs(t *testing.T, server model.Server, mode string) ([]byte, []byte) {
	t.Helper()
	settings := model.Settings{Mode: mode}
	adapterInput := singconf.Input{
		Server: server, SocksPort: 19872, User: "local", Pass: "own-offline-proxy-password", Settings: settings,
	}
	if mode == "tun" {
		adapterInput.BindInterface, adapterInput.ServerIP = "fixture-physical", "192.0.2.1"
	}
	adapter, err := singconf.Build(adapterInput)
	if err != nil {
		t.Fatal(err)
	}
	bridged, err := singconf.Bridge(server, 19872, "local", "own-offline-proxy-password")
	if err != nil {
		t.Fatal(err)
	}
	main, err := xrayconf.Build(xrayconf.Input{
		Server: bridged, Settings: settings, HTTPPort: 19873, User: "local", Pass: "own-offline-proxy-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	return adapter, main
}
