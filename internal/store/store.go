// Package store keeps the client's state on disk: subscriptions, servers, profiles, settings
// and probe results per network. The file holds keys (subscription URLs, UUIDs, passwords),
// so on Windows it is encrypted with DPAPI for the current user; elsewhere it is a 0600 file.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"luch/internal/brand"
	"luch/internal/model"
)

// State is everything we persist.
type State struct {
	Version       int                               `json:"version"`
	Subscriptions []model.Subscription              `json:"subscriptions"`
	Servers       []model.Server                    `json:"servers"`
	Profiles      []model.RoutingProfile            `json:"profiles"`
	Settings      model.Settings                    `json:"settings"`
	Probes        map[string]map[string]model.Probe `json:"probes"` // network id -> server id -> last probe
	LastServerID  string                            `json:"lastServerID"`
	// LabelKey makes the labels that replace server addresses in logs and diagnostics
	// (app.Redactor). Random per install; absent in 0.1.0 files, created on first start.
	LabelKey []byte `json:"labelKey,omitempty"`
}

// Protector encrypts the state file at rest.
type Protector interface {
	Protect([]byte) ([]byte, error)
	Unprotect([]byte) ([]byte, error)
	Name() string
}

// Store reads and writes state.dat in a folder.
type Store struct {
	dir  string
	prot Protector
	mu   sync.Mutex
}

const fileName = "state.dat"

// magic prefixes tell a protected file from plain JSON.
var magic = []byte("LUCH1\n")

// Open uses dir (created if missing) with the platform protector.
func Open(dir string) (*Store, error) {
	return OpenWith(dir, DefaultProtector())
}

// OpenWith uses a given protector (tests).
func OpenWith(dir string, p Protector) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, prot: p}, nil
}

// Dir is the data folder.
func (s *Store) Dir() string { return s.dir }

// Load returns the saved state, or defaults when nothing is saved yet. A damaged file
// falls back to the backup of the previous save.
func (s *Store) Load() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.read(filepath.Join(s.dir, fileName))
	if errors.Is(err, os.ErrNotExist) {
		bst, berr := s.read(filepath.Join(s.dir, fileName+".bak"))
		if berr == nil {
			return bst, nil
		}
		return Defaults(), nil
	}
	if err != nil {
		bst, berr := s.read(filepath.Join(s.dir, fileName+".bak"))
		if berr == nil {
			return bst, nil
		}
		return Defaults(), fmt.Errorf("файл настроек повреждён, начинаю с чистого листа: %w", err)
	}
	return st, nil
}

// ErrDecrypt: the saved state exists but this Windows account cannot decrypt it (DPAPI
// keys belong to the account that wrote it).
var ErrDecrypt = errors.New("не удалось расшифровать сохранённые данные")

// CheckReadable reports ErrDecrypt when a saved state exists and cannot be decrypted by
// this account. A missing file is fine.
func (s *Store) CheckReadable() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.read(filepath.Join(s.dir, fileName))
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if errors.Is(err, ErrDecrypt) {
		return err
	}
	return nil
}

func (s *Store) read(path string) (State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return State{}, err
	}
	if bytes.HasPrefix(b, magic) {
		b, err = s.prot.Unprotect(b[len(magic):])
		if err != nil {
			return State{}, fmt.Errorf("%w (%s): %v", ErrDecrypt, s.prot.Name(), err)
		}
	}
	st := Defaults()
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, err
	}
	if st.Probes == nil {
		st.Probes = map[string]map[string]model.Probe{}
	}
	return st, nil
}

// Save writes the state atomically and keeps the previous file as a backup.
func (s *Store) Save(st State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st.Version = 1
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	enc, err := s.prot.Protect(b)
	if err != nil {
		return fmt.Errorf("шифрование (%s): %w", s.prot.Name(), err)
	}
	if s.prot.Name() != "plain" {
		b = append(append([]byte{}, magic...), enc...)
	}
	path := filepath.Join(s.dir, fileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		_ = os.Remove(path + ".bak")
		_ = os.Rename(path, path+".bak")
	}
	return os.Rename(tmp, path)
}

// Defaults are the settings of a fresh install.
func Defaults() State {
	return State{
		Version: 1,
		Settings: model.Settings{
			Mode:        "proxy",
			ProfileID:   "",
			Fingerprint: "chrome",
			Fragment:    "auto",
			Theme:       "system",
			AutoConnect: false,
			KillSwitch:  false,
		},
		Probes: map[string]map[string]model.Probe{},
	}
}

// DataDir picks where to keep data. Portable layout first: a "data" folder next to the
// executable when that folder can be written; otherwise the per-user config folder.
func DataDir() string {
	if exe, err := os.Executable(); err == nil {
		d := filepath.Join(filepath.Dir(exe), "data")
		if writable(d) {
			return d
		}
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	name := brand.Name
	if runtime.GOOS != "windows" {
		name = brand.ID
	}
	return filepath.Join(base, name)
}

func writable(dir string) bool {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".w-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

type plain struct{}

func (plain) Protect(b []byte) ([]byte, error)   { return b, nil }
func (plain) Unprotect(b []byte) ([]byte, error) { return b, nil }
func (plain) Name() string                       { return "plain" }

// Plain stores JSON as is (the file is still 0600).
func Plain() Protector { return plain{} }
