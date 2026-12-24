package core

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"time"
)

// SingBoxVersion is the sing-box release the client is built and tested against. The
// official binary runs as a separate process (GPL-3.0; not linked, not copied).
const SingBoxVersion = "1.14.11"

// SingBox is the second core: official sing-box in Dir. It only carries a password-protected
// loopback SOCKS from Xray to servers Xray cannot handle (CONTRACT.md 0.3.0).
type SingBox struct {
	Dir string
}

func (s *SingBox) Name() string { return "singbox" }

// Bin is the path to the binary.
func (s *SingBox) Bin() string {
	name := "sing-box"
	if runtime.GOOS == "windows" {
		name = "sing-box.exe"
	}
	return filepath.Join(s.Dir, name)
}

var singVersionRe = regexp.MustCompile(`sing-box version (\d+\.\d+\.\d+)`)

func (s *SingBox) Version(ctx context.Context) (string, error) {
	fi, err := os.Stat(s.Bin())
	if err != nil {
		return "", ErrNotInstalled
	}
	if v, ok := cachedVersion(s.Bin(), fi); ok {
		return v, nil
	}
	v, err := s.version(ctx)
	if err == nil {
		storeVersion(s.Bin(), fi, v)
	}
	return v, err
}

func (s *SingBox) version(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Bin(), "version")
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("sing-box version: %w", err)
	}
	m := singVersionRe.FindSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("sing-box version: непонятный ответ %q", firstLine(string(out)))
	}
	return string(m[1]), nil
}

// Test runs `sing-box check -c stdin`.
func (s *SingBox) Test(ctx context.Context, config []byte) error {
	if _, err := os.Stat(s.Bin()); err != nil {
		return ErrNotInstalled
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Bin(), "check", "--disable-color", "-c", "stdin")
	hideWindow(cmd)
	cmd.Dir = s.Dir
	cmd.Env = s.env()
	cmd.Stdin = bytes.NewReader(config)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return &SingConfigError{Output: tail(string(out), 6)}
	}
	return nil
}

// SingConfigError is a config sing-box refused.
type SingConfigError struct{ Output string }

func (e *SingConfigError) Error() string {
	return "sing-box не принял конфиг: " + e.Output
}

func (s *SingBox) env() []string { return os.Environ() }

func (s *SingBox) Runner() Runner {
	return &LocalRunner{Bin: s.Bin(), Dir: s.Dir, Env: s.env(), Args: []string{"run", "--disable-color", "-c", "stdin"}}
}
