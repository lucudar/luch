package xrayconf

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"luch/internal/links"
	"luch/internal/model"
)

// Anonymous non-selected outbounds are pruned by providerOutbounds. A retained
// tagged peer, even when unused by routing, is still built by the pinned core.
func TestAnonymousInsecureOutbound033(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for anonymous/tagged outbound config proof")
	}
	outbound := func(tag any, insecure bool) map[string]any {
		tls := map[string]any{"serverName": "own.example.test"}
		if insecure {
			tls["allowInsecure"] = true
		}
		out := map[string]any{
			"protocol": "vless",
			"settings": map[string]any{"vnext": []any{map[string]any{
				"address": "own.example.test", "port": 443,
				"users": []any{map[string]any{"id": ip033UUID, "encryption": "none"}},
			}}},
			"streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": tls},
		}
		if tag != nil {
			out["tag"] = tag
		}
		return out
	}
	for _, tc := range []struct {
		name     string
		extra    bool
		tag      any
		rejected bool
	}{
		{name: "clean"},
		{name: "anonymous-insecure", extra: true},
		{name: "empty-tag-insecure", extra: true, tag: ""},
		{name: "tagged-insecure", extra: true, tag: "retained", rejected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outbounds := []any{outbound("selected", false)}
			if tc.extra {
				outbounds = append(outbounds, outbound(tc.tag, true))
			}
			raw, _ := json.Marshal(map[string]any{"outbounds": outbounds})
			rows, err := links.Parse(string(raw))
			if err != nil || len(rows) != 1 {
				t.Fatal("own full config did not parse")
			}
			server := rows[0]
			if (server.Unsupported != "") != tc.rejected {
				t.Fatalf("rejected=%v, want %v: %s", server.Unsupported != "", tc.rejected, server.Unsupported)
			}
			input := Input{Server: server, HTTPPort: freePort(t), Settings: model.Settings{Mode: "proxy"}}
			if tc.rejected {
				if _, err := Build(input); err == nil {
					t.Fatal("application accepted retained insecure peer")
				}
				// Test-only: inspect the raw retained core constraint to prove
				// why the importer rejects it. The application never does this.
				input.Server.Unsupported = ""
			}
			config, err := Build(input)
			if err != nil {
				t.Fatal(err)
			}
			hasInsecure := strings.Contains(string(config), `"allowInsecure": true`)
			if hasInsecure != tc.rejected {
				t.Fatal("anonymous peer was retained or tagged trust switch was silently removed")
			}
			path := filepath.Join(t.TempDir(), "own-anonymous.json")
			if err := os.WriteFile(path, config, 0600); err != nil {
				t.Fatal(err)
			}
			output, coreErr := exec.Command(bin, "run", "-test", "-config", path).CombinedOutput()
			if tc.rejected {
				exit, ok := coreErr.(*exec.ExitError)
				if !ok || exit.ExitCode() != 23 {
					t.Fatalf("retained insecure peer: want core exit23, got %v\n%s", coreErr, output)
				}
				t.Log("tagged insecure peer rejected by Parse/Build; retained raw core config exits23")
			} else if coreErr != nil || !strings.Contains(string(output), "Configuration OK") {
				t.Fatalf("pruned/clean config not executable: %v\n%s", coreErr, output)
			} else {
				t.Log("clean/anonymous-pruned config: Configuration OK")
			}
		})
	}
}
