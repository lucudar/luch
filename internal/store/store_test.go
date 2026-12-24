package store

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"luch/internal/model"
)

type xorProt struct{}

func (xorProt) Protect(b []byte) ([]byte, error) {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ 0x5a
	}
	return out, nil
}
func (p xorProt) Unprotect(b []byte) ([]byte, error) { return p.Protect(b) }
func (xorProt) Name() string                         { return "xor" }

func TestRoundTripProtectedAndBackup(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenWith(dir, xorProt{})
	st, err := s.Load()
	if err != nil || st.Settings.Mode != "proxy" {
		t.Fatalf("defaults: %+v %v", st.Settings, err)
	}
	st.Subscriptions = []model.Subscription{{ID: "1", URL: "https://secret.example/sub/TOKEN"}}
	st.Probes["net"] = map[string]model.Probe{"s": {State: "ok"}}
	if err := s.Save(st); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "state.dat"))
	if bytes.Contains(raw, []byte("TOKEN")) {
		t.Fatal("secret stored in clear")
	}
	st.Settings.Mode = "tun"
	if err := s.Save(st); err != nil {
		t.Fatal(err)
	}
	// Damage the main file: the backup of the previous save is used.
	os.WriteFile(filepath.Join(dir, "state.dat"), []byte("LUCH1\ngarbage"), 0o600)
	got, err := s.Load()
	if err != nil || len(got.Subscriptions) != 1 || got.Settings.Mode != "proxy" || got.Probes["net"]["s"].State != "ok" {
		t.Fatalf("backup: %+v %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "state.dat.bak")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v", fi.Mode())
	}
}
