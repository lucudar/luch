package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Xray is Xray-core installed in Dir (xray[.exe], geo files next to it or in AssetDir).
type Xray struct {
	Dir      string // folder with the binary
	AssetDir string // folder with geoip.dat/geosite.dat; empty = Dir
}

func (x *Xray) Name() string { return "xray" }

// Bin is the path to the binary.
func (x *Xray) Bin() string {
	name := "xray"
	if runtime.GOOS == "windows" {
		name = "xray.exe"
	}
	return filepath.Join(x.Dir, name)
}

func (x *Xray) assetDir() string {
	if x.AssetDir != "" {
		return x.AssetDir
	}
	return x.Dir
}

func (x *Xray) env() []string {
	return append(os.Environ(), "XRAY_LOCATION_ASSET="+x.assetDir())
}

var versionRe = regexp.MustCompile(`Xray (\d+\.\d+\.\d+)`)

func (x *Xray) Version(ctx context.Context) (string, error) {
	fi, err := os.Stat(x.Bin())
	if err != nil {
		return "", ErrNotInstalled
	}
	if v, ok := cachedVersion(x.Bin(), fi); ok {
		return v, nil
	}
	v, err := x.version(ctx)
	if err == nil {
		storeVersion(x.Bin(), fi, v)
	}
	return v, err
}

func (x *Xray) version(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, x.Bin(), "version")
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("xray version: %w", err)
	}
	m := versionRe.FindSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("xray version: непонятный ответ %q", firstLine(string(out)))
	}
	return string(m[1]), nil
}

// Test runs `xray run -test` with the config on stdin.
func (x *Xray) Test(ctx context.Context, config []byte) error {
	if _, err := os.Stat(x.Bin()); err != nil {
		return ErrNotInstalled
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, x.Bin(), "run", "-test", "-format", "json", "-c", "stdin:")
	hideWindow(cmd)
	cmd.Env = x.env()
	cmd.Dir = x.Dir
	cmd.Stdin = bytes.NewReader(config)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return &ConfigError{Output: tail(string(out), 6)}
	}
	return nil
}

// ConfigError is a config Xray refused; Output is the end of what it printed.
type ConfigError struct{ Output string }

func (e *ConfigError) Error() string { return "Xray не принял конфиг: " + e.Output }

func (x *Xray) Runner() Runner { return &LocalRunner{Bin: x.Bin(), Dir: x.Dir, Env: x.env()} }

// LocalRunner starts the core binary as a child process. The config goes over stdin,
// so keys never touch the disk. The child dies with us (job object on Windows,
// parent-death signal on Linux).
type LocalRunner struct {
	Bin string
	Dir string
	Env []string
	// Args overrides the default arguments (run -format json -c stdin:).
	Args []string
}

func (r *LocalRunner) Start(ctx context.Context, config []byte, logf LogFunc) (Instance, error) {
	if _, err := os.Stat(r.Bin); err != nil {
		return nil, ErrNotInstalled
	}
	args := r.Args
	if args == nil {
		args = []string{"run", "-format", "json", "-c", "stdin:"}
	}
	cmd := exec.Command(r.Bin, args...)
	cmd.Dir = r.Dir
	cmd.Env = r.Env
	cmd.Stdin = bytes.NewReader(config)
	hideWindow(cmd)
	setChildAttrs(cmd)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("не удалось запустить ядро: %w", err)
	}
	if err := afterStart(cmd); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	p := &proc{cmd: cmd, done: make(chan struct{})}
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			p.remember(line)
			if logf != nil {
				logf(line)
			}
		}
	}()
	go func() {
		err := cmd.Wait()
		pw.Close()
		p.mu.Lock()
		if p.stopping {
			err = nil
		} else if err == nil {
			err = errors.New("ядро завершилось")
		}
		if err != nil {
			if last := strings.Join(p.last, "\n"); last != "" {
				err = fmt.Errorf("%w: %s", err, tail(last, 4))
			}
		}
		p.err = err
		p.mu.Unlock()
		close(p.done)
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = p.Stop()
		case <-p.done:
		}
	}()
	return p, nil
}

type proc struct {
	cmd      *exec.Cmd
	done     chan struct{}
	mu       sync.Mutex
	err      error
	stopping bool
	last     []string
}

func (p *proc) remember(line string) {
	p.mu.Lock()
	p.last = append(p.last, line)
	if len(p.last) > 20 {
		p.last = p.last[len(p.last)-20:]
	}
	p.mu.Unlock()
}

func (p *proc) Done() <-chan struct{} { return p.done }

func (p *proc) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

func (p *proc) Stop() error {
	select {
	case <-p.done:
		return nil
	default:
	}
	p.mu.Lock()
	p.stopping = true
	p.mu.Unlock()
	terminate(p.cmd)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// PID of a local instance, 0 for others (tests, diagnostics).
func PID(i Instance) int {
	if p, ok := i.(*proc); ok && p.cmd.Process != nil {
		return p.cmd.Process.Pid
	}
	if p, ok := i.(*luchProc); ok && p.cmd.Process != nil {
		return p.cmd.Process.Pid
	}
	return 0
}
