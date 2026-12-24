package links_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func hy2XrayFixtures() map[string]string {
	return map[string]string{
		"obfs":          "hy2://password@example.test:443?obfs=salamander&obfs-password=obfs-password",
		"hop":           "hy2://password@example.test:443?mport=443,5000-5100&hopInterval=15s",
		"hop authority": "hy2://password@example.test:443,5000-5100?hopInterval=15s",
		"hop IPv6":      "hy2://password@[::1]:443,5000-5100?hopInterval=15s",
		"combined":      "hy2://user:p%40ss@example.test:443?obfs=salamander&obfs-password=obfs-password&mport=443,5000-5100&hopInterval=15&pinSHA256=" + strings.Repeat("01", 32),
		"bandwidth":     "hy2://password@example.test:443?up=20&down=50",
		"pin":           "hy2://password@example.test:443?pinSHA256=" + strings.Repeat("01", 32),
		"Clash":         "proxies:\n- {type: hysteria2, server: example.test, port: 443, password: password, obfs: salamander, obfs-password: obfs-password, ports: '443,5000-5100', hop-interval: 15}",
	}
}

func TestHY2XrayMasksAndPins(t *testing.T) {
	for name, text := range hy2XrayFixtures() {
		t.Run(name, func(t *testing.T) {
			s := one(t, text)
			if s.Unsupported != "" || s.Core != "xray" || len(s.SingBox) > 0 {
				t.Fatalf("wrong HY2 core: %s", s.Unsupported)
			}
			o := object(t, s.Outbound)
			stream := o["streamSettings"].(map[string]any)
			if name == "combined" {
				masks := stream["finalmask"].(map[string]any)["udp"].([]any)
				if len(masks) != 2 || masks[0].(map[string]any)["type"] != "salamander" || masks[1].(map[string]any)["type"] != "udphop" {
					t.Fatal("HY2 mask order or shape")
				}
				hop := masks[1].(map[string]any)["settings"].(map[string]any)
				if hop["remotePorts"] != "443,5000-5100" || hop["interval"] != float64(15) {
					t.Fatal("hopping syntax not translated")
				}
				if len(s.Notes) == 0 {
					t.Fatal("pin verification semantics undisclosed")
				}
			}
			if binary := os.Getenv("XRAY_BIN"); binary != "" {
				b, _ := json.Marshal(map[string]any{"outbounds": []json.RawMessage{s.Outbound}})
				path := filepath.Join(t.TempDir(), "xray.json")
				if os.WriteFile(path, b, 0600) != nil {
					t.Fatal("write config")
				}
				if output, err := exec.Command(binary, "run", "-test", "-config", path).CombinedOutput(); err != nil {
					t.Fatalf("pinned Xray rejected synthetic %s: %s", name, output)
				}
			}
		})
	}
}

func TestSingOtherCommonFormsAndAuthorityRanges(t *testing.T) {
	for _, text := range []string{
		"ss://aes-192-gcm:password@example.test:8388",
		"ss://aes-128-cfb:password@example.test:8388",
		"ss://" + b64("aes-256-ctr:password") + "@example.test:8388",
		"proxies:\n- {type: ss, server: example.test, port: 8388, cipher: aes-192-gcm, password: password}",
		"naive+https://user:password@example.test:443?sni=edge.test",
		"hysteria://password@example.test:443,5000-5100?up=20&down=50",
		"hy2://password@example.test:443,5000-5100?up=20&obfs=gecko&obfs-password=obfs-password",
	} {
		s := one(t, text)
		if !parsedUsable(s) || s.Core != "singbox" {
			t.Fatalf("common form rejected: %s", s.Unsupported)
		}
		if binary := os.Getenv("SINGBOX_BIN"); binary != "" {
			b, _ := json.Marshal(map[string]any{"outbounds": []json.RawMessage{s.SingBox}})
			path := filepath.Join(t.TempDir(), "sing.json")
			if os.WriteFile(path, b, 0600) != nil {
				t.Fatal("write config")
			}
			if output, err := exec.Command(binary, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("sing-box rejected common form: %s", output)
			}
		}
	}
	for _, text := range []string{
		"hy2://password@example.test:443,5000-5100?mport=1234",
		"hy2://password@example.test:443,5000-5100?hopInterval=0",
		"hy2://password@example.test:99999,5000-5100",
		"hysteria://password@[::1]:70000-80000",
	} {
		if one(t, text).Unsupported == "" {
			t.Fatal("ambiguous/invalid authority hopping accepted")
		}
	}
}
