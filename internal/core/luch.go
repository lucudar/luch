package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

// Luch is luch-core (folder luch-core/ of the repository): our own core on the Xray-core
// library. One process holds the TUN adapter, DNS and inbounds for the whole session, and
// the next config (another server, other routes) is applied in place over its control
// stream instead of starting a new process. Protocols and TLS are Xray's.
type Luch struct {
	Dir      string // folder with the binary (core/, next to xray.exe)
	AssetDir string // geoip.dat/geosite.dat; empty = Dir
}

func (l *Luch) Name() string { return "luch-core" }

// Bin is the path to the binary.
func (l *Luch) Bin() string {
	name := "luch-core"
	if runtime.GOOS == "windows" {
		name = "luch-core.exe"
	}
	return filepath.Join(l.Dir, name)
}

// Installed reports whether the binary is there.
func (l *Luch) Installed() bool {
	st, err := os.Stat(l.Bin())
	return err == nil && !st.IsDir()
}

func (l *Luch) assetDir() string {
	if l.AssetDir != "" {
		return l.AssetDir
	}
	return l.Dir
}

func (l *Luch) env() []string {
	return append(os.Environ(), "XRAY_LOCATION_ASSET="+l.assetDir())
}

var luchVersionRe = regexp.MustCompile(`luch-core (\S+) \(Xray (\S+)\)`)

// Version is "<luch-core version> (Xray <version>)".
func (l *Luch) Version(ctx context.Context) (string, error) {
	fi, err := os.Stat(l.Bin())
	if err != nil {
		return "", ErrNotInstalled
	}
	if v, ok := cachedVersion(l.Bin(), fi); ok {
		return v, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, l.Bin(), "version")
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("luch-core version: %w", err)
	}
	m := luchVersionRe.FindSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("luch-core version: непонятный ответ %q", firstLine(string(out)))
	}
	v := fmt.Sprintf("%s (Xray %s)", m[1], m[2])
	storeVersion(l.Bin(), fi, v)
	return v, nil
}

// Test validates a config without running it (luch-core test).
func (l *Luch) Test(ctx context.Context, config []byte) error {
	if !l.Installed() {
		return ErrNotInstalled
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, l.Bin(), "test")
	hideWindow(cmd)
	cmd.Env = l.env()
	cmd.Dir = l.Dir
	cmd.Stdin = strings.NewReader(string(config))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return &ConfigError{Output: tail(string(out), 6)}
	}
	return nil
}

func (l *Luch) Runner() Runner { return &luchRunner{l: l} }

// Applier is a running core that takes the next config in place.
type Applier interface {
	Instance
	// Apply changes the running core to config. *RestartError: the change needs a new
	// process (nothing changed); another error: the config was refused and the running
	// one stays.
	Apply(ctx context.Context, config []byte, assetDir string) (ApplyResult, error)
}

// ApplyResult describes an in-place change.
type ApplyResult struct {
	Replaced []string // outbound tags replaced or added
	Removed  []string // outbound tags removed
	Ms       float64  // inside the core
}

// RestartError: the change cannot be made in place (inbounds, TUN, DNS ...).
type RestartError struct{ Reason string }

func (e *RestartError) Error() string { return e.Reason }

type luchRunner struct{ l *Luch }

type luchReq struct {
	ID       int64           `json:"id"`
	Op       string          `json:"op"`
	Config   json.RawMessage `json:"config,omitempty"`
	AssetDir string          `json:"assetDir,omitempty"`
}

type luchReply struct {
	ID       int64           `json:"id"`
	Stats    json.RawMessage `json:"stats"`
	OK       bool            `json:"ok"`
	Error    string          `json:"error"`
	Restart  bool            `json:"restart"`
	Ms       float64         `json:"ms"`
	Replaced []string        `json:"replaced"`
	Removed  []string        `json:"removed"`
}

// luchProc is one running luch-core.
type luchProc struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	done  chan struct{}

	reqMu sync.Mutex // one request at a time
	next  int64
	reply chan luchReply

	mu       sync.Mutex
	err      error
	stopping bool
	last     []string
}

func (r *luchRunner) Start(ctx context.Context, config []byte, logf LogFunc) (Instance, error) {
	if !r.l.Installed() {
		return nil, ErrNotInstalled
	}
	cmd := exec.Command(r.l.Bin(), "run")
	cmd.Dir = r.l.Dir
	cmd.Env = r.l.env()
	hideWindow(cmd)
	setChildAttrs(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("не удалось запустить luch-core: %w", err)
	}
	if err := afterStart(cmd); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	p := &luchProc{cmd: cmd, stdin: stdin, done: make(chan struct{}), reply: make(chan luchReply, 1)}
	var logWG sync.WaitGroup
	logWG.Add(2)
	go func() {
		defer logWG.Done()
		sc := bufio.NewScanner(stderr)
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
		defer logWG.Done()
		dec := json.NewDecoder(stdout)
		for {
			var rep luchReply
			if err := dec.Decode(&rep); err != nil {
				return
			}
			select {
			case p.reply <- rep:
			default: // nobody waits (a request timed out): drop
			}
		}
	}()
	go func() {
		logWG.Wait() // all output read before Wait closes the pipes
		err := cmd.Wait()
		p.mu.Lock()
		if p.stopping {
			err = nil
		} else if err == nil {
			err = errors.New("luch-core завершился")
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
	rep, err := p.call(ctx, luchReq{Op: "start", Config: json.RawMessage(compact(config)), AssetDir: r.l.assetDir()}, 60*time.Second)
	if err == nil && !rep.OK {
		err = errors.New(rep.Error)
	}
	if err != nil {
		_ = p.Stop()
		return nil, fmt.Errorf("luch-core не запустился: %w", err)
	}
	return p, nil
}

func compact(b []byte) []byte {
	var out bytes.Buffer
	if err := json.Compact(&out, b); err != nil {
		return b // let the core report what is wrong
	}
	return out.Bytes()
}

// call sends one request and waits for its reply.
func (p *luchProc) call(ctx context.Context, req luchReq, timeout time.Duration) (luchReply, error) {
	p.reqMu.Lock()
	defer p.reqMu.Unlock()
	p.next++
	req.ID = p.next
	line, err := json.Marshal(req)
	if err != nil {
		return luchReply{}, err
	}
	if _, err := p.stdin.Write(append(line, '\n')); err != nil {
		return luchReply{}, fmt.Errorf("luch-core не принимает команды: %w", err)
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	for {
		select {
		case rep := <-p.reply:
			if rep.ID != req.ID {
				continue // a late reply to a request that timed out
			}
			return rep, nil
		case <-p.done:
			return luchReply{}, p.Err()
		case <-ctx.Done():
			return luchReply{}, ctx.Err()
		case <-t.C:
			return luchReply{}, fmt.Errorf("luch-core не ответил за %s", timeout)
		}
	}
}

// Apply changes the running core to config in place.
func (p *luchProc) Apply(ctx context.Context, config []byte, assetDir string) (ApplyResult, error) {
	rep, err := p.call(ctx, luchReq{Op: "apply", Config: json.RawMessage(compact(config)), AssetDir: assetDir}, 60*time.Second)
	if err != nil {
		return ApplyResult{}, err
	}
	if rep.Restart {
		return ApplyResult{}, &RestartError{Reason: rep.Error}
	}
	if !rep.OK {
		return ApplyResult{}, errors.New(rep.Error)
	}
	return ApplyResult{Replaced: rep.Replaced, Removed: rep.Removed, Ms: rep.Ms}, nil
}

// Renew starts a new generation of connections (network changed, computer woke up): all
// outbounds are replaced by fresh ones, the TUN adapter, DNS and filters stay.
func (p *luchProc) Renew(ctx context.Context) (ApplyResult, error) {
	rep, err := p.call(ctx, luchReq{Op: "renew"}, 30*time.Second)
	if err != nil {
		return ApplyResult{}, err
	}
	if !rep.OK {
		return ApplyResult{}, errors.New(rep.Error)
	}
	return ApplyResult{Replaced: rep.Replaced, Ms: rep.Ms}, nil
}

// LuchStats are luch-core's counters (counts only, no addresses).
type LuchStats struct {
	Failed     map[string]int64 `json:"failed"` // failed outbound flows by stage: dns tcp tls auth nodata other
	Last       string           `json:"last"`
	LastAgoS   int64            `json:"lastAgoS"`
	TunErrors  int64            `json:"tunErrors"`
	UDPDrops   int64            `json:"udpDrops"`
	UDPFlows   int64            `json:"udpFlows"`
	Renews     int64            `json:"renews"`
	Rerouted   int64            `json:"rerouted"` // live flows closed: changed rules sent them elsewhere
	UDPMoved   int64            `json:"udpMoved"` // UDP destinations moved to another flow, same reason
	Goroutines int              `json:"goroutines"`
	HeapMB     float64          `json:"heapMB"`
	UptimeS    int64            `json:"uptimeS"`
	SockBuf    struct {
		UDPSockets int64 `json:"udpSockets"`
		UDPRcvMin  int   `json:"udpRcvMin"`
		UDPRcvMax  int   `json:"udpRcvMax"`
		UDPSndMin  int   `json:"udpSndMin"`
		UDPSndMax  int   `json:"udpSndMax"`
		TCPSockets int64 `json:"tcpSockets"`
		TCPRcvMin  int   `json:"tcpRcvMin"`
		TCPSndMin  int   `json:"tcpSndMin"`
	} `json:"sockBuf"`
}

// Stats reads the counters.
func (p *luchProc) Stats(ctx context.Context) (LuchStats, error) {
	var st LuchStats
	rep, err := p.call(ctx, luchReq{Op: "stats"}, 5*time.Second)
	if err != nil {
		return st, err
	}
	if !rep.OK {
		return st, errors.New(rep.Error)
	}
	err = json.Unmarshal(rep.Stats, &st)
	return st, err
}

// String is one line for the log and the diagnostics file.
func (s LuchStats) String() string {
	return fmt.Sprintf("неудачные соединения по стадиям: dns %d, tcp %d, tls %d, авторизация %d, нет данных %d, другое %d (последняя: %s %d с назад); ошибки TUN %d; UDP: потоков %d, отброшено пакетов %d; обновлений соединений %d; закрыто при смене правил %d (UDP-адресатов перенесено %d); буферы UDP %d-%d/%d-%d байт (%d сокетов), TCP %d/%d; горутин %d, память %.0f МБ, работает %d с",
		s.Failed["dns"], s.Failed["tcp"], s.Failed["tls"], s.Failed["auth"], s.Failed["nodata"], s.Failed["other"], nameOrDash(s.Last), s.LastAgoS,
		s.TunErrors, s.UDPFlows, s.UDPDrops, s.Renews, s.Rerouted, s.UDPMoved, s.SockBuf.UDPRcvMin, s.SockBuf.UDPRcvMax, s.SockBuf.UDPSndMin, s.SockBuf.UDPSndMax, s.SockBuf.UDPSockets,
		s.SockBuf.TCPRcvMin, s.SockBuf.TCPSndMin, s.Goroutines, s.HeapMB, s.UptimeS)
}

func nameOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (p *luchProc) remember(line string) {
	p.mu.Lock()
	p.last = append(p.last, line)
	if len(p.last) > 20 {
		p.last = p.last[len(p.last)-20:]
	}
	p.mu.Unlock()
}

func (p *luchProc) Done() <-chan struct{} { return p.done }

func (p *luchProc) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// Stop asks the core to stop, and kills it if it does not within 3 s. On Windows the core
// exits without closing its TUN (Windows removes the adapter, routes and Xray's WFP
// session with the process, as with xray.exe): see luch-core main.go "stop".
func (p *luchProc) Stop() error {
	select {
	case <-p.done:
		return nil
	default:
	}
	p.mu.Lock()
	already := p.stopping
	p.stopping = true
	p.mu.Unlock()
	if !already {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, _ = p.call(ctx, luchReq{Op: "stop"}, 3*time.Second)
			_ = p.stdin.Close()
		}()
	}
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
	return nil
}
