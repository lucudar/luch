// Package prober judges servers by real traffic, not by ping: each probe downloads more
// than 64 KB through the server and watches for the ~16 KB freeze that TSPU applies to
// connections it dislikes.
//
// All servers of one run share one core process: one password-protected SOCKS inbound per
// server on 127.0.0.1, routed to that server's outbound.
package prober

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"luch/internal/core"
	"luch/internal/model"
)

// Options tune a probe. Zero values take the defaults.
type Options struct {
	// URL is the test download; "{bytes}" in it is replaced by Bytes, and a Range header
	// asks for the same amount. Empty = DefaultURL with DefaultFallbacks.
	URL string
	// Fallbacks are independent test addresses tried before calling a server bad, so one
	// test host failing cannot make every server look frozen.
	Fallbacks       []string
	Fragment        string        // off|auto|on: TLS ClientHello fragmentation, see Probe.Fragment
	Bytes           int64         // how much to read, default 128 KB
	MinBytes        int64         // how much counts as "works", default 64 KB
	StallTimeout    time.Duration // no new bytes this long = frozen, default 5 s
	Timeout         time.Duration // whole probe of one server, default 20 s
	SlowKbps        int           // below this the server is "slow", default 1500
	SlowFirstByteMs int           // first byte later than this is "slow", default 4000
	Concurrency     int           // servers probed at once, default 8
	DirectTimeout   time.Duration // plain TCP check, default 4 s
	BatchSize       int           // servers per core process, default 40
}

// DefaultURL is Cloudflare's speed test; DefaultFallbacks are other networks (CacheFly,
// Hetzner) serving big static files with Range support.
const DefaultURL = "https://speed.cloudflare.com/__down?bytes={bytes}"

var DefaultFallbacks = []string{
	"https://cachefly.cachefly.net/1mb.test",
	"https://fsn1-speed.hetzner.com/100MB.bin",
}

// Light is a cheaper probe for watching the active server: 32 KB is still more than the
// ~16 KB after which TSPU freezes a connection.
func (o Options) Light() Options {
	o.Bytes, o.MinBytes = 32<<10, 28<<10
	return o
}

func (o Options) withDefaults() Options {
	if o.URL == "" {
		o.URL = DefaultURL
		if o.Fallbacks == nil {
			o.Fallbacks = DefaultFallbacks
		}
	}
	if o.Fragment == "" {
		o.Fragment = "off"
	}
	if o.Bytes == 0 {
		o.Bytes = 128 << 10
	}
	if o.MinBytes == 0 {
		o.MinBytes = 64 << 10
	}
	if o.MinBytes > o.Bytes {
		o.MinBytes = o.Bytes
	}
	if o.StallTimeout == 0 {
		o.StallTimeout = 5 * time.Second
	}
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	if o.SlowKbps == 0 {
		o.SlowKbps = 1500
	}
	if o.SlowFirstByteMs == 0 {
		o.SlowFirstByteMs = 4000
	}
	if o.Concurrency == 0 {
		o.Concurrency = 8
	}
	if o.DirectTimeout == 0 {
		o.DirectTimeout = 4 * time.Second
	}
	if o.BatchSize == 0 {
		o.BatchSize = 40
	}
	return o
}

// Prober runs probes through a core.
type Prober struct {
	Core core.Core
	Opts Options
	Logf func(format string, args ...any)
	// Now is replaceable in tests.
	Now func() time.Time
	// Bind, when it returns a name, binds the probe core's connections to that network
	// interface. In TUN mode the probes must leave through the physical adapter, not
	// through our own tunnel.
	Bind func() string
	// Bridge starts the second core for a server with Core "singbox" and returns the server
	// as Xray reaches it (a loopback SOCKS) plus a stop function. nil = such servers are down.
	Bridge func(ctx context.Context, s model.Server) (model.Server, func(), error)
}

func (p *Prober) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// Probe checks every server and calls onResult as each finishes (may be nil).
// Servers marked Unsupported come back as "down" without being started.
func (p *Prober) Probe(ctx context.Context, servers []model.Server, onResult func(model.Probe)) []model.Probe {
	return p.ProbeWith(ctx, p.Opts, servers, onResult)
}

// ProbeWith is Probe with other options (light monitor probes, fragmentation mode).
func (p *Prober) ProbeWith(ctx context.Context, opts Options, servers []model.Server, onResult func(model.Probe)) []model.Probe {
	o := opts.withDefaults()
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	results := make([]model.Probe, len(servers))
	var mu sync.Mutex
	emit := func(i int, pr model.Probe) {
		pr.ServerID = servers[i].ID
		pr.At = now().Unix()
		mu.Lock()
		results[i] = pr
		mu.Unlock()
		if onResult != nil {
			onResult(pr)
		}
	}
	var idx []int
	for i, s := range servers {
		if s.Unsupported != "" {
			emit(i, model.Probe{State: model.ProbeDown, Reason: "не поддерживается: " + s.Unsupported})
			continue
		}
		idx = append(idx, i)
	}
	for start := 0; start < len(idx); start += o.BatchSize {
		end := min(start+o.BatchSize, len(idx))
		p.probeBatch(ctx, o, servers, idx[start:end], emit)
		if ctx.Err() != nil {
			break
		}
	}
	for i := range results {
		if results[i].State == "" {
			results[i] = model.Probe{ServerID: servers[i].ID, State: model.ProbeUnknown, Reason: "проверка прервана", At: now().Unix()}
		}
	}
	return results
}

func (p *Prober) probeBatch(ctx context.Context, o Options, servers []model.Server, idx []int, emit func(int, model.Probe)) {
	batch := make([]model.Server, len(idx))
	for k, i := range idx {
		batch[k] = servers[i]
	}
	if len(batch) > 1 {
		var plain, sing []int
		for k, s := range batch {
			if s.Core == model.CoreSingbox {
				sing = append(sing, idx[k])
			} else {
				plain = append(plain, idx[k])
			}
		}
		if len(sing) > 0 {
			// Each sing-box server gets its own second core: probe them one by one, beside
			// the shared batch of the others.
			var wg sync.WaitGroup
			sem := make(chan struct{}, 4)
			for _, i := range sing {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					p.probeBatch(ctx, o, servers, []int{i}, emit)
				}(i)
			}
			if len(plain) > 0 {
				p.probeBatch(ctx, o, servers, plain, emit)
			}
			wg.Wait()
			return
		}
	}
	if len(batch) == 1 && batch[0].Core == model.CoreSingbox {
		if p.Bridge == nil {
			emit(idx[0], model.Probe{State: model.ProbeDown, Reason: "второе ядро sing-box недоступно"})
			return
		}
		bridged, stop, err := p.Bridge(ctx, batch[0])
		if err != nil {
			emit(idx[0], model.Probe{State: model.ProbeDown, Reason: "sing-box: " + shortErr(err)})
			return
		}
		defer stop()
		batch[0] = bridged
	}
	all, err := FreePorts(2 * len(batch))
	if err != nil {
		for _, i := range idx {
			emit(i, model.Probe{State: model.ProbeUnknown, Reason: "нет свободных портов: " + err.Error()})
		}
		return
	}
	ports := all[:len(batch)]
	fragPorts := make([]int, len(batch))
	if o.Fragment != "off" {
		for k, srv := range batch {
			if FragmentEligible(srv) {
				fragPorts[k] = all[len(batch)+k]
			}
		}
	}
	user, pass := RandomToken(8), RandomToken(16)
	bind := ""
	if p.Bind != nil {
		bind = p.Bind()
	}
	cfg, bad := BuildProbeConfig(batch, ports, fragPorts, user, pass, bind)
	for k, why := range bad {
		emit(idx[k], model.Probe{State: model.ProbeDown, Reason: why})
	}
	if len(bad) == len(batch) {
		return
	}
	waitList := append([]int{}, ports...)
	for k, fp := range fragPorts {
		if _, isBad := bad[k]; !isBad && fp != 0 {
			waitList = append(waitList, fp)
		}
	}
	inst, err := p.startCore(ctx, cfg, waitList, nil)
	if err != nil && len(batch)-len(bad) > 1 {
		// One bad outbound makes Xray refuse the whole config: find it by running each alone.
		p.logf("проба: общий конфиг не запустился (%v), проверяю серверы по одному", err)
		var wg sync.WaitGroup
		sem := make(chan struct{}, 4)
		for k := range batch {
			if _, isBad := bad[k]; isBad {
				continue
			}
			wg.Add(1)
			go func(k int) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				p.probeBatch(ctx, o, servers, []int{idx[k]}, emit)
			}(k)
		}
		wg.Wait()
		return
	}
	if err != nil {
		for k, i := range idx {
			if _, isBad := bad[k]; !isBad {
				emit(i, model.Probe{State: model.ProbeDown, Reason: "ядро не приняло настройки сервера: " + shortErr(err)})
			}
		}
		return
	}
	defer inst.Stop()

	sem := make(chan struct{}, o.Concurrency)
	var wg sync.WaitGroup
	for k := range batch {
		if _, isBad := bad[k]; isBad {
			continue
		}
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			pr := judge(ctx, o, ports[k], fragPorts[k], user, pass, batch[k])
			p.logf("проба %s: %s %s", batch[k].Name, pr.State, pr.Reason)
			emit(idx[k], pr)
		}(k)
	}
	wg.Wait()
}

// judge probes one server: the main test address, then independent fallbacks before a
// bad verdict, then (Fragment "auto") the same server with ClientHello fragmentation.
func judge(ctx context.Context, o Options, port, fragPort int, user, pass string, s model.Server) model.Probe {
	run := func(port int) (model.Probe, Result) {
		var r Result
		var pr model.Probe
		for i, url := range append([]string{o.URL}, o.Fallbacks...) {
			oo := o
			oo.URL = url
			r = ProbeVia(ctx, oo, fmt.Sprintf("127.0.0.1:%d", port), user, pass, s)
			pr = toProbe(r, oo)
			if Usable(pr.State) || ctx.Err() != nil || (r.DirectChecked && r.DirectErr != nil) {
				if i > 0 && Usable(pr.State) {
					pr.Reason = strings.TrimSpace(pr.Reason + " (основной адрес проверки не ответил, проверено через запасной)")
				}
				break
			}
		}
		return pr, r
	}
	if o.Fragment == "on" && fragPort != 0 {
		pr, _ := run(fragPort)
		pr.Fragment = true
		return pr
	}
	pr, r := run(port)
	if o.Fragment == "auto" && fragPort != 0 && (pr.State == model.ProbeFrozen || pr.State == model.ProbeBlocked) &&
		!(r.DirectChecked && r.DirectErr != nil) && ctx.Err() == nil {
		fp, _ := run(fragPort)
		if Usable(fp.State) {
			fp.Fragment = true
			fp.Reason = strings.TrimSpace("без фрагментации: " + pr.Reason + "; с фрагментацией TLS работает. " + fp.Reason)
			return fp
		}
	}
	return pr
}

func toProbe(r Result, o Options) model.Probe {
	state, reason, kbps := Classify(r, o)
	pr := model.Probe{State: state, Reason: reason, Kbps: kbps, Bytes: r.Bytes, FirstByteMs: r.FirstByteMs, ConnectMs: r.DirectMs}
	if !r.DirectChecked {
		pr.ConnectMs = r.TunnelMs
	}
	return pr
}

// FragmentEligible: fragmentation splits the TLS ClientHello of TCP transports.
func FragmentEligible(s model.Server) bool {
	if s.Core == model.CoreSingbox {
		return false // Xray only reaches it over loopback; sing-box fragments itself (Settings.Fragment "on")
	}
	sec := strings.ToLower(s.Security)
	return !isUDP(s) && (sec == "tls" || sec == "reality")
}

func (p *Prober) startCore(ctx context.Context, cfg []byte, ports []int, bad map[int]string) (core.Instance, error) {
	var lines []string
	var mu sync.Mutex
	inst, err := p.Core.Runner().Start(ctx, cfg, func(l string) {
		mu.Lock()
		lines = append(lines, l)
		mu.Unlock()
	})
	if err != nil {
		return nil, err
	}
	var want []int
	for _, port := range ports {
		if port != 0 {
			want = append(want, port)
		}
	}
	if err := WaitPorts(ctx, want, inst, 10*time.Second); err != nil {
		_ = inst.Stop()
		return nil, err
	}
	return inst, nil
}

func withTimes(r Result, tunnel, first *atomic.Int64) Result {
	r.TunnelMs = int(tunnel.Load())
	if v := first.Load(); v > 0 {
		r.FirstByteMs = int(v)
	}
	return r
}

// ProbeVia downloads the test URL through a SOCKS5 proxy and records what happened.
func ProbeVia(ctx context.Context, o Options, socksAddr, user, pass string, s model.Server) Result {
	o = o.withDefaults()
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var r Result

	// Plain TCP check of the server itself, in parallel; skipped for UDP transports.
	directDone := make(chan struct{})
	if s.Address != "" && s.Port > 0 && !isUDP(s) {
		r.DirectChecked = true
		go func() {
			defer close(directDone)
			t0 := time.Now()
			d := net.Dialer{Timeout: o.DirectTimeout}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(s.Address, strconv.Itoa(s.Port)))
			r.DirectMs = int(time.Since(t0).Milliseconds())
			if err == nil {
				c.Close()
			} else if ctx.Err() == nil {
				// The core would dial the same address: no point waiting for the tunnel.
				cancel()
			}
			r.DirectErr = err
		}()
	} else {
		close(directDone)
	}

	dialer, err := proxy.SOCKS5("tcp", socksAddr, &proxy.Auth{User: user, Password: pass}, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		r.Err = err
		<-directDone
		return r
	}
	tr := &http.Transport{
		DialContext:           dialer.(proxy.ContextDialer).DialContext,
		DisableKeepAlives:     true,
		DisableCompression:    true,
		TLSHandshakeTimeout:   o.Timeout,
		ResponseHeaderTimeout: o.Timeout,
	}
	defer tr.CloseIdleConnections()
	t0 := time.Now()
	// The transport may still call these after a timeout returned: keep them atomic and
	// copy into r only when returning.
	var tunnelMs, firstMs atomic.Int64
	trace := &httptrace.ClientTrace{
		GotConn:              func(httptrace.GotConnInfo) { tunnelMs.Store(time.Since(t0).Milliseconds()) },
		GotFirstResponseByte: func() { firstMs.Store(time.Since(t0).Milliseconds()) },
	}
	target := strings.ReplaceAll(o.URL, "{bytes}", strconv.FormatInt(o.Bytes, 10))
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target, nil)
	if err != nil {
		r.Err = err
		<-directDone
		return withTimes(r, &tunnelMs, &firstMs)
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", o.Bytes-1))

	type respOrErr struct {
		resp *http.Response
		err  error
	}
	ch := make(chan respOrErr, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		ch <- respOrErr{resp, err}
	}()
	var resp *http.Response
	select {
	case v := <-ch:
		resp, err = v.resp, v.err
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		r.Err = err
		<-directDone
		return withTimes(r, &tunnelMs, &firstMs)
	}
	defer resp.Body.Close()
	r.Status = resp.StatusCode

	// Read with a stall watchdog: the freeze leaves the connection open and silent.
	buf := make([]byte, 16<<10)
	var firstBody time.Time
	// One channel for data and the final error keeps their order: the last chunk (often
	// returned together with io.EOF) is always counted before the end is judged.
	type chunk struct {
		n   int
		err error
	}
	events := make(chan chunk, 1)
	go func() {
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 || err != nil {
				select {
				case events <- chunk{n, err}:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	stall := time.NewTimer(o.StallTimeout)
	defer stall.Stop()
loop:
	for {
		select {
		case ev := <-events:
			if ev.n > 0 {
				if firstBody.IsZero() {
					firstBody = time.Now()
				}
				r.Bytes += int64(ev.n)
				if r.Bytes >= o.Bytes {
					r.Complete = true
					break loop
				}
			}
			if ev.err != nil {
				if errors.Is(ev.err, io.EOF) {
					r.Complete = r.Bytes >= o.MinBytes
				} else {
					r.Err = ev.err
				}
				break loop
			}
			if !stall.Stop() {
				<-stall.C
			}
			stall.Reset(o.StallTimeout)
		case <-stall.C:
			r.Stalled = true
			break loop
		case <-ctx.Done():
			r.Stalled = true
			r.Err = ctx.Err()
			break loop
		}
	}
	if !firstBody.IsZero() {
		r.BodyTime = time.Since(firstBody)
		if r.Stalled {
			r.BodyTime -= o.StallTimeout
		}
	}
	cancel()
	<-directDone
	return withTimes(r, &tunnelMs, &firstMs)
}

func isUDP(s model.Server) bool {
	p := strings.ToLower(s.Protocol)
	t := strings.ToLower(s.Transport)
	return p == "hysteria" || p == "hysteria2" || p == "wireguard" || t == "kcp" || t == "mkcp" || t == "quic" || t == "hysteria"
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// BuildProbeConfig makes an Xray config with one SOCKS inbound per server. bad maps the
// index of a server whose outbound could not be used to the reason.
func BuildProbeConfig(servers []model.Server, ports, fragPorts []int, user, pass, bindIface string) ([]byte, map[int]string) {
	bad := map[int]string{}
	var inbounds, outbounds, rules []any
	inbound := func(tag string, port int) map[string]any {
		return map[string]any{
			"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks",
			"settings": map[string]any{"auth": "password", "udp": false,
				"accounts": []any{map[string]any{"user": user, "pass": pass}}},
		}
	}
	needFrag := false
	for k, s := range servers {
		ob, err := ProxyOutbound(s)
		if err != nil {
			bad[k] = err.Error()
			continue
		}
		if fragPorts != nil && fragPorts[k] != 0 {
			fob, _ := ProxyOutbound(s)
			ss, _ := fob["streamSettings"].(map[string]any)
			if ss == nil {
				ss = map[string]any{}
				fob["streamSettings"] = ss
			}
			so, _ := ss["sockopt"].(map[string]any)
			if so == nil {
				so = map[string]any{}
				ss["sockopt"] = so
			}
			so["dialerProxy"] = "probe-frag"
			fin, fout := fmt.Sprintf("probe-fin-%d", k), fmt.Sprintf("probe-fout-%d", k)
			fob["tag"] = fout
			outbounds = append(outbounds, fob)
			inbounds = append(inbounds, inbound(fin, fragPorts[k]))
			rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{fin}, "outboundTag": fout})
			needFrag = true
		}
		in := fmt.Sprintf("probe-in-%d", k)
		out := fmt.Sprintf("probe-out-%d", k)
		ob["tag"] = out
		if bindIface != "" {
			ss, _ := ob["streamSettings"].(map[string]any)
			if ss == nil {
				ss = map[string]any{}
				ob["streamSettings"] = ss
			}
			so, _ := ss["sockopt"].(map[string]any)
			if so == nil {
				so = map[string]any{}
				ss["sockopt"] = so
			}
			so["interface"] = bindIface
		}
		outbounds = append(outbounds, ob)
		inbounds = append(inbounds, inbound(in, ports[k]))
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{in}, "outboundTag": out})
	}
	if needFrag {
		// The same TLS ClientHello fragmentation xrayconf uses for Fragment "on".
		frag := map[string]any{"tag": "probe-frag", "protocol": "freedom",
			"settings": map[string]any{"fragment": map[string]any{"packets": "tlshello", "length": "100-200", "interval": "10-20"}}}
		if bindIface != "" {
			frag["streamSettings"] = map[string]any{"sockopt": map[string]any{"interface": bindIface}}
		}
		outbounds = append(outbounds, frag)
	}
	outbounds = append(outbounds, map[string]any{"tag": "block", "protocol": "blackhole"})
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": rules},
	}
	b, _ := json.Marshal(cfg)
	return b, bad
}

// ProxyOutbound returns the server's Xray outbound as a map. A server that came as a full
// config uses its first outbound that goes somewhere (not freedom/blackhole/dns/loopback).
func ProxyOutbound(s model.Server) (map[string]any, error) {
	raw := s.Outbound
	if len(raw) == 0 && len(s.FullConfig) > 0 {
		var full struct {
			Outbounds []json.RawMessage `json:"outbounds"`
		}
		if err := json.Unmarshal(s.FullConfig, &full); err != nil {
			return nil, fmt.Errorf("полный конфиг не читается: %v", err)
		}
		for _, o := range full.Outbounds {
			var head struct {
				Protocol string `json:"protocol"`
			}
			_ = json.Unmarshal(o, &head)
			switch head.Protocol {
			case "freedom", "blackhole", "dns", "loopback", "":
				continue
			}
			raw = o
			break
		}
	}
	if len(raw) == 0 {
		return nil, errors.New("у сервера нет настроек подключения")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("настройки сервера не читаются: %v", err)
	}
	// A chain to another outbound cannot be followed inside the probe config.
	if ss, ok := m["streamSettings"].(map[string]any); ok {
		if so, ok := ss["sockopt"].(map[string]any); ok {
			delete(so, "dialerProxy")
		}
	}
	delete(m, "proxySettings")
	return m, nil
}

// FreePorts returns n distinct free TCP ports on 127.0.0.1.
func FreePorts(n int) ([]int, error) {
	ls := make([]net.Listener, 0, n)
	defer func() {
		for _, l := range ls {
			l.Close()
		}
	}()
	ports := make([]int, 0, n)
	for i := 0; i < n; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		ls = append(ls, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	return ports, nil
}

// WaitPorts waits until every port accepts a TCP connection or the core exits.
func WaitPorts(ctx context.Context, ports []int, inst core.Instance, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for _, port := range ports {
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		// Start polling fast (a core opens its ports within tens of milliseconds) and back
		// off to 100 ms: 0.2.0 slept 100 ms before the second try, which was most of the
		// time from Connect to "on" (measured, evidence-engine/perf).
		wait := 5 * time.Millisecond
		for {
			c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
			if err == nil {
				c.Close()
				break
			}
			select {
			case <-inst.Done():
				if e := inst.Err(); e != nil {
					return e
				}
				return errors.New("ядро завершилось сразу после запуска")
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			if wait < 100*time.Millisecond {
				wait *= 2
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("ядро не открыло порт %d за %s", port, timeout)
			}
		}
	}
	return nil
}

// RandomToken returns n random bytes as hex.
func RandomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
