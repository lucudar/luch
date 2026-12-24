//go:build windows

package main

// The bench step: where the speed goes on real Windows. Same harness for every build
// (the workflow compiles it against the base and the head engine), same runner, same test
// servers, alternating runs. Numbers go to bench.jsonl; nothing here is a pass/fail check
// except that the measured path really is the one named (TUN address, server saw it).

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"luch/internal/model"
)

var (
	windivertDir  = flag.String("windivert", "", "bench: folder with WinDivert.dll and WinDivert64.sys")
	benchLabel    = flag.String("label", "head", "bench: name of the measured build")
	benchVariants = flag.Bool("variants", false, "bench: also measure TUN variants (MTU, sing-box in front)")
	benchSecs     = flag.Duration("bench-transfer", 8*time.Second, "bench: length of one transfer")
)

// fakeIP is where test programs connect in TUN and proxy modes: an address the test server
// redirects to the local download server, so the path is client -> core -> server ->
// download server, and the destination is not local (local addresses never enter a TUN).
// Not a TEST-NET address: geoip:private holds those, so the client's routing sent them
// direct and run 51656222110 measured nothing through a server. The redirect on the test
// server keeps every packet on the runner.
const fakeIP = "1.2.3.4"

type benchRow struct {
	Label  string  `json:"label"`
	Impair string  `json:"impair"`
	Server string  `json:"server"`
	Mode   string  `json:"mode"`
	Metric string  `json:"metric"`
	Value  float64 `json:"value"`
	Unit   string  `json:"unit"`
	N      int     `json:"n"`
	Detail string  `json:"detail,omitempty"`
}

type benchCtx struct {
	impair, server, mode string
}

func (b benchCtx) put(metric string, v float64, unit string, n int, detail string, a ...any) {
	r := benchRow{Label: *benchLabel, Impair: b.impair, Server: b.server, Mode: b.mode, Metric: metric, Value: v, Unit: unit, N: n, Detail: fmt.Sprintf(detail, a...)}
	logf("BENCH %s %s %s %s %s = %.2f %s (n=%d) %s", r.Label, r.Impair, r.Server, r.Mode, metric, v, unit, n, r.Detail)
	f, err := os.OpenFile(filepath.Join(*outDir, "bench.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err == nil {
		bb, _ := json.Marshal(r)
		f.Write(append(bb, '\n'))
		f.Close()
	}
}

// ---- download server ----

type bulkServer struct{ port, tlsPort int }

func startBulk(dir string) *bulkServer {
	mux := http.NewServeMux()
	zero := make([]byte, 64<<10)
	mux.HandleFunc("/dl", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		for {
			if _, err := w.Write(zero); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/ul", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, n)
	})
	mux.HandleFunc("/s", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		panic(err)
	}
	tl, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		panic(err)
	}
	_ = os.MkdirAll(dir, 0o755)
	certFile, keyFile := selfSigned(dir)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		panic(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	tsrv := &http.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}}
	go tsrv.ServeTLS(tl, "", "")
	atCleanup(func() { srv.Close(); tsrv.Close() })
	return &bulkServer{port: ln.Addr().(*net.TCPAddr).Port, tlsPort: tl.Addr().(*net.TCPAddr).Port}
}

// ---- test servers (Xray, from the client's own core file, see testServer) ----

type benchServer struct {
	*testServer
	port int
	name string
}

func x25519() (priv, pub string, err error) {
	out, err := cmdOut(filepath.Join(*coreDir, "xray.exe"), "x25519")
	if err != nil {
		return "", "", fmt.Errorf("xray x25519: %v %s", err, out)
	}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch {
		case k == "privatekey" || k == "private key":
			priv = v
		case strings.Contains(k, "publickey") || strings.Contains(k, "public key") || k == "password":
			pub = v // 26.x prints "Password (PublicKey): ..."
		}
	}
	if priv == "" || pub == "" {
		return "", "", fmt.Errorf("xray x25519: unexpected output %q", out)
	}
	return priv, pub, nil
}

func startBenchServer(kind, phys string, ip netip.Addr, back *bulkServer) (*benchServer, error) {
	port := freePort()
	dir := filepath.Join(*outDir, "bench-server-"+kind)
	_ = os.MkdirAll(dir, 0o755)
	priv, pub, err := x25519()
	if err != nil {
		return nil, err
	}
	sid := "0123abcd"
	reality := map[string]any{"show": false, "target": fmt.Sprintf("%s:%d", ip, back.tlsPort), "serverNames": []string{"bench.test"}, "privateKey": priv, "shortIds": []string{"", sid}}
	client := map[string]any{"id": testUUID}
	stream := map[string]any{"network": "tcp", "security": "reality", "realitySettings": reality}
	q := url.Values{"security": {"reality"}, "sni": {"bench.test"}, "fp": {"chrome"}, "pbk": {pub}, "sid": {sid}, "encryption": {"none"}}
	switch kind {
	case "reality-vision":
		client["flow"] = "xtls-rprx-vision"
		q.Set("type", "tcp")
		q.Set("flow", "xtls-rprx-vision")
	case "xhttp-reality":
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{"path": "/bench", "mode": "auto"}
		q.Set("type", "xhttp")
		q.Set("path", "/bench")
		q.Set("mode", "auto")
	default:
		return nil, fmt.Errorf("unknown server kind %q", kind)
	}
	bound := map[string]any{"sockopt": map[string]any{"interface": phys}}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning", "access": filepath.Join(dir, "access.log"), "error": filepath.Join(dir, "error.log")},
		"inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": []any{client}, "decryption": "none"}, "streamSettings": stream}},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIPv4"}, "streamSettings": bound},
			// Xray 26 freedom blocks private targets for VLESS inbounds by default ("target
			// blocked by a firewall rule"), and the download server is on the runner's private
			// address: allow exactly that address, or run 51667418691 measured nothing.
			map[string]any{"tag": "bulk", "protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("%s:%d", ip, back.port),
				"firewall": []any{map[string]any{"action": "allow", "ip": []string{ip.String()}}}}},
			map[string]any{"tag": "bulks", "protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("%s:%d", ip, back.tlsPort),
				"firewall": []any{map[string]any{"action": "allow", "ip": []string{ip.String()}}}}},
			// DNS that reaches the server (the sing-box front asks 1.1.1.1 through the tunnel) is
			// answered by the server's own resolver, like a VPN server's DNS would be.
			map[string]any{"tag": "dns-out", "protocol": "dns", "settings": map[string]any{}},
		},
		"routing": map[string]any{"rules": []any{
			map[string]any{"type": "field", "port": "53", "outboundTag": "dns-out"},
			map[string]any{"type": "field", "ip": []string{fakeIP}, "port": "80", "outboundTag": "bulk"},
			map[string]any{"type": "field", "ip": []string{fakeIP}, "port": "443", "outboundTag": "bulks"},
		}},
		"dns": map[string]any{"servers": []any{"1.1.1.1"}},
	}
	b, _ := json.MarshalIndent(cfg, "", " ")
	path := filepath.Join(dir, "config.json")
	_ = os.WriteFile(path, b, 0o600)
	cmd := exec.Command(filepath.Join(*coreDir, "xray.exe"), "run", "-c", path)
	out, _ := os.Create(filepath.Join(dir, "stdout.log"))
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	atCleanup(func() { _ = cmd.Process.Kill(); out.Close() })
	waitFor(10*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	if !alive(uint32(cmd.Process.Pid)) {
		b, _ := os.ReadFile(filepath.Join(dir, "stdout.log"))
		return nil, fmt.Errorf("server exited: %s", oneLine(string(b)))
	}
	link := fmt.Sprintf("vless://%s@%s:%d?%s#%s", testUUID, ip, port, q.Encode(), url.PathEscape("Bench "+kind))
	return &benchServer{testServer: &testServer{cmd: cmd, log: filepath.Join(dir, "access.log"), link: link}, port: port, name: kind}, nil
}

// ---- measurements ----

func median(v []float64) float64 {
	if len(v) == 0 {
		return -1
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

func pct(v []float64, p float64) float64 {
	if len(v) == 0 {
		return -1
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	i := int(p*float64(len(s)-1) + 0.5)
	return s[i]
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func freshName() string {
	var b [5]byte
	_, _ = rand.Read(b[:])
	return "lb" + hex.EncodeToString(b[:]) + ".example.com"
}

// dnsOnce sends ONE query (no retransmission, like the first try of any resolver) and
// waits up to timeout. lost=true: no answer.
func dnsOnce(server, name string, timeout time.Duration) (time.Duration, bool) {
	c, err := net.DialTimeout("udp4", server, time.Second)
	if err != nil {
		return 0, true
	}
	defer c.Close()
	var id [2]byte
	_, _ = rand.Read(id[:])
	q := []byte{id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	t := time.Now()
	_ = c.SetDeadline(t.Add(timeout))
	if _, err := c.Write(q); err != nil {
		return 0, true
	}
	b := make([]byte, 1500)
	for {
		n, err := c.Read(b)
		if err != nil {
			return 0, true
		}
		if n >= 12 && b[0] == id[0] && b[1] == id[1] {
			return time.Since(t), false
		}
	}
}

// osResolve asks the Windows resolver (DNS Client service), as a browser does.
func osResolve(name string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t := time.Now()
	_, err := net.DefaultResolver.LookupHost(ctx, name)
	d := time.Since(t)
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		err = nil // a fresh random name: "no such host" is the answer
	}
	return d, err
}

type benchNet struct {
	base  string // http://host:port
	baseS string // https://host:port
	proxy *url.URL
}

func (n benchNet) transport(keep bool) *http.Transport {
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: !keep, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, MaxIdleConnsPerHost: 8,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, ForceAttemptHTTP2: false}
	if n.proxy != nil {
		tr.Proxy = http.ProxyURL(n.proxy)
	}
	return tr
}

// ttfb: a new HTTPS connection and a small request, to response headers (a page's first
// request after DNS).
func (n benchNet) ttfb() (time.Duration, error) {
	tr := n.transport(false)
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	t := time.Now()
	resp, err := cl.Get(n.baseS + "/s")
	if err != nil {
		return 0, err
	}
	d := time.Since(t)
	resp.Body.Close()
	return d, nil
}

// download reads from `conns` parallel connections for dur; Mbit/s after the first second
// (slow start is reported by the total too).
func (n benchNet) download(conns int, dur time.Duration) (steady, total float64, err error) {
	tr := n.transport(true)
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr}
	ctx, cancel := context.WithTimeout(context.Background(), dur)
	defer cancel()
	var bytes, after1 atomic.Int64
	start := time.Now()
	var wg sync.WaitGroup
	var firstErr atomic.Value
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, "GET", n.base+"/dl", nil)
			resp, err := cl.Do(req)
			if err != nil {
				firstErr.CompareAndSwap(nil, err)
				return
			}
			defer resp.Body.Close()
			b := make([]byte, 256<<10)
			for {
				k, err := resp.Body.Read(b)
				bytes.Add(int64(k))
				if time.Since(start) > time.Second {
					after1.Add(int64(k))
				}
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	el := time.Since(start).Seconds()
	if e, _ := firstErr.Load().(error); e != nil && bytes.Load() == 0 {
		return 0, 0, e
	}
	return float64(after1.Load()) * 8 / 1e6 / (el - 1), float64(bytes.Load()) * 8 / 1e6 / el, nil
}

type timedReader struct {
	end  time.Time
	sent int64
	buf  []byte
}

func (r *timedReader) Read(p []byte) (int, error) {
	if time.Now().After(r.end) {
		return 0, io.EOF
	}
	n := copy(p, r.buf)
	r.sent += int64(n)
	return n, nil
}

func (n benchNet) upload(dur time.Duration) (float64, error) {
	tr := n.transport(false)
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: dur + 20*time.Second}
	r := &timedReader{end: time.Now().Add(dur), buf: make([]byte, 64<<10)}
	t := time.Now()
	resp, err := cl.Post(n.base+"/ul", "application/octet-stream", r)
	if err != nil {
		return 0, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var got int64
	fmt.Sscan(string(body), &got)
	return float64(got) * 8 / 1e6 / time.Since(t).Seconds(), nil
}

// cpuOf sums kernel+user time of processes.
func cpuOf(pids []uint32) time.Duration {
	var sum time.Duration
	for _, p := range pids {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p)
		if err != nil {
			continue
		}
		var c, e, k, u windows.Filetime
		if windows.GetProcessTimes(h, &c, &e, &k, &u) == nil {
			sum += time.Duration((int64(k.HighDateTime)<<32|int64(k.LowDateTime))+(int64(u.HighDateTime)<<32|int64(u.LowDateTime))) * 100
		}
		windows.CloseHandle(h)
	}
	return sum
}

// clientCores: core processes that are ours and not test servers.
func clientCores(servers map[uint32]bool) []uint32 {
	var out []uint32
	for _, name := range []string{"xray.exe", "sing-box.exe"} {
		for _, p := range children(name) {
			if !servers[p] {
				out = append(out, p)
			}
		}
	}
	return out
}

// measurePath runs the transfer and latency measurements over one path.
func measurePath(b benchCtx, n benchNet, servers map[uint32]bool, tun bool) {
	var tt []float64
	fails := 0
	for i := 0; i < 8; i++ {
		d, err := n.ttfb()
		if err != nil {
			fails++
			continue
		}
		tt = append(tt, ms(d))
	}
	b.put("https_first_byte_p50", median(tt), "ms", len(tt), "%d failed, p90 %.1f", fails, pct(tt, 0.9))
	cores := clientCores(servers)
	c0, t0 := cpuOf(cores), time.Now()
	steady, total, err := n.download(1, *benchSecs)
	cpu := float64(cpuOf(cores)-c0) / float64(time.Since(t0)) * 100
	if err != nil {
		b.put("download_1conn", -1, "Mbit/s", 0, "error: %s", shortErr(err))
	} else {
		b.put("download_1conn", steady, "Mbit/s", 1, "total incl. first second %.1f; core CPU %.0f%% of one core", total, cpu)
	}
	steady, total, err = n.download(4, *benchSecs)
	if err != nil {
		b.put("download_4conn", -1, "Mbit/s", 0, "error: %s", shortErr(err))
	} else {
		b.put("download_4conn", steady, "Mbit/s", 4, "total incl. first second %.1f", total)
	}
	up, err := n.upload(*benchSecs)
	if err != nil {
		b.put("upload_1conn", -1, "Mbit/s", 0, "error: %s", shortErr(err))
	} else {
		b.put("upload_1conn", up, "Mbit/s", 1, "")
	}
	if tun {
		measureDNS(b)
	}
}

// measureDNS: single tries to the TUN's DNS (lost first answers) and the Windows resolver.
func measureDNS(b benchCtx) {
	var lat []float64
	lost := 0
	for i := 0; i < 30; i++ {
		d, l := dnsOnce("172.19.0.2:53", freshName(), 2*time.Second)
		if l {
			lost++
		} else {
			lat = append(lat, ms(d))
		}
		time.Sleep(50 * time.Millisecond)
	}
	b.put("dns_single_try_lost", float64(lost), "of 30", 30, "answered p50 %.1f ms, p90 %.1f ms", median(lat), pct(lat, 0.9))
	var os []float64
	errs := 0
	for i := 0; i < 12; i++ {
		d, err := osResolve(freshName())
		if err != nil {
			errs++
		}
		os = append(os, ms(d))
	}
	b.put("dns_windows_resolver_p50", median(os), "ms", len(os), "p90 %.1f, max %.1f, %d errors", pct(os, 0.9), pct(os, 1), errs)
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 140 {
		s = s[:140]
	}
	return s
}

// connectCycles: n connects and disconnects; time of Connect, of the engine's own TUN
// check (from its log), and whether the first DNS query right after "connected" answered.
func connectCycles(b benchCtx, h *harness, srv model.Server, n int) bool {
	var conn, check, first []float64
	firstLost := 0
	for i := 0; i < n; i++ {
		var mu sync.Mutex
		var tCheck, tOn time.Time
		h.setLogHook(func(t time.Time, line string) {
			mu.Lock()
			defer mu.Unlock()
			if strings.Contains(line, "Проверяю, что трафик программ") && tCheck.IsZero() {
				tCheck = t
			}
			if strings.Contains(line, "подключено через") && tOn.IsZero() {
				tOn = t
			}
		})
		t := time.Now()
		err := h.app.Connect(srv.ID)
		d := time.Since(t)
		h.setLogHook(nil)
		if err != nil || h.app.GetStatus().State != model.StateOn {
			b.put("connect_error", -1, "", 0, "%v %+v", err, h.app.GetStatus())
			_ = h.app.Disconnect()
			return false
		}
		conn = append(conn, ms(d))
		mu.Lock()
		if !tCheck.IsZero() && tOn.After(tCheck) {
			check = append(check, ms(tOn.Sub(tCheck)))
		}
		mu.Unlock()
		if h.mode == "tun" {
			fd, lost := dnsOnce("172.19.0.2:53", freshName(), 2*time.Second)
			if lost {
				firstLost++
			} else {
				first = append(first, ms(fd))
			}
		}
		if i < n-1 {
			_ = h.app.Disconnect()
			time.Sleep(time.Second)
		}
	}
	b.put("connect_time_p50", median(conn), "ms", len(conn), "max %.0f", pct(conn, 1))
	if h.mode == "tun" {
		b.put("tun_check_time_p50", median(check), "ms", len(check), "max %.0f (engine log: check started -> connected)", pct(check, 1))
		b.put("first_dns_after_connect_lost", float64(firstLost), "of "+fmt.Sprint(n), n, "answered p50 %.1f ms", median(first))
	}
	return true
}

type impairment struct {
	name  string
	delay time.Duration
	loss  float64
}

var impairments = []impairment{{"none", 0, 0}, {"wan80ms-loss0.5", 40 * time.Millisecond, 0.005}}

func withImpair(im impairment, ports []int, f func()) {
	if im.delay == 0 && im.loss == 0 {
		f()
		return
	}
	ne, err := startNetem(*windivertDir, portFilter(ports...), im.delay, im.loss)
	if err != nil {
		logf("netem not available: %v", err)
		benchCtx{impair: im.name}.put("netem_error", -1, "", 0, "%s", shortErr(err))
		return
	}
	defer ne.Close()
	f()
}

func benchStep() {
	if !expect(isAdmin(), "elevated", "TUN needs administrator rights") {
		return
	}
	phys, ip, _ := physical()
	logf("physical adapter %q %s; build %s", phys, ip, *benchLabel)
	if !ip.IsValid() {
		fail("physical adapter", "no IPv4 on %q", phys)
		return
	}
	front := startBulk(filepath.Join(*outDir, "bulk-front")) // direct path (impaired)
	back := startBulk(filepath.Join(*outDir, "bulk-back"))   // behind the test server (not impaired)
	kinds := []string{"reality-vision", "xhttp-reality"}
	servers := map[string]*benchServer{}
	spids := map[uint32]bool{}
	for _, k := range kinds {
		s, err := startBenchServer(k, phys, ip, back)
		if !expect(err == nil, "bench server "+k, "%v", err) {
			return
		}
		servers[k] = s
		spids[s.pid()] = true
	}
	for _, im := range impairments {
		withImpair(im, []int{front.port, front.tlsPort}, func() {
			direct := benchNet{base: fmt.Sprintf("http://%s:%d", ip, front.port), baseS: fmt.Sprintf("https://%s:%d", ip, front.tlsPort)}
			measurePath(benchCtx{impair: im.name, server: "-", mode: "direct"}, direct, spids, false)
			b := benchCtx{impair: im.name, server: "-", mode: "direct"}
			var os []float64
			for i := 0; i < 12; i++ {
				d, _ := osResolve(freshName())
				os = append(os, ms(d))
			}
			b.put("dns_windows_resolver_p50", median(os), "ms", len(os), "p90 %.1f, max %.1f (runner's own DNS, not impaired)", pct(os, 0.9), pct(os, 1))
		})
		for _, k := range kinds {
			srv := servers[k]
			for _, mode := range []string{"proxy", "tun"} {
				withImpair(im, []int{srv.port}, func() { benchMode(im.name, srv, mode, spids, "") })
			}
		}
		if *benchVariants {
			srv := servers["reality-vision"]
			for _, v := range []string{"xray-mtu9000", "sb-front-system", "sb-front-gvisor", "sb-front-mixed"} {
				withImpair(im, []int{srv.port}, func() { benchMode(im.name, srv, "tun", spids, v) })
			}
		}
	}
}

// benchMode connects the engine (mode proxy or tun; variant "" = the build as it is) and
// measures. Variants rewrite the core config or put sing-box's TUN in front of Xray.
func benchMode(impair string, srv *benchServer, mode string, spids map[uint32]bool, variant string) {
	label := mode
	if variant != "" {
		label = "tun:" + variant
	}
	b := benchCtx{impair: impair, server: srv.name, mode: label}
	engineMode := mode
	if strings.HasPrefix(variant, "sb-front") {
		engineMode = "proxy"
	}
	buildHook = nil
	if variant == "xray-mtu9000" {
		buildHook = func(cfg []byte) []byte { return setTunMTU(cfg, 9000) }
	}
	defer func() { buildHook = nil }()
	h := newHarness(engineMode, false)
	defer h.close()
	s, err := h.importLink(srv.link)
	if err != nil {
		b.put("import_error", -1, "", 0, "%v", err)
		return
	}
	if variant == "" {
		if !connectCycles(b, h, s, 3) {
			return
		}
	} else if err := h.app.Connect(s.ID); err != nil {
		b.put("connect_error", -1, "", 0, "%v", err)
		return
	}
	n := benchNet{base: "http://" + fakeIP, baseS: "https://" + fakeIP}
	if engineMode == "proxy" {
		n.proxy = &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", lastHTTPPort.Load())}
	}
	if strings.HasPrefix(variant, "sb-front") {
		stop, err := startSingFront(strings.TrimPrefix(variant, "sb-front-"), int(lastSocksPort.Load()))
		if err != nil {
			b.put("front_error", -1, "", 0, "%v", err)
			return
		}
		defer stop()
		n.proxy = nil
	}
	if mode == "tun" {
		// The path must really be the TUN.
		_, local, err := fetch(n.base+"/s", nil, nil)
		if err != nil && !strings.Contains(err.Error(), "HTTP 204") {
			b.put("path_error", -1, "", 0, "%v", err)
		}
		if !inTunNet(local) {
			b.put("path_error", -1, "", 0, "connection from %q, not the TUN", local)
			return
		}
	}
	mark := srv.logSize()
	measurePath(b, n, spids, mode == "tun")
	if srv.logSize() == mark {
		b.put("path_error", -1, "", 0, "test server saw nothing")
	}
}

// setTunMTU rewrites the TUN inbound's MTU in an Xray config.
func setTunMTU(cfg []byte, mtu int) []byte {
	var m map[string]any
	if json.Unmarshal(cfg, &m) != nil {
		return cfg
	}
	ins, _ := m["inbounds"].([]any)
	for _, in := range ins {
		if o, ok := in.(map[string]any); ok && o["protocol"] == "tun" {
			if s, ok := o["settings"].(map[string]any); ok {
				s["mtu"] = mtu
			}
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return cfg
	}
	return b
}

// startSingFront runs sing-box's TUN in front of the engine's local SOCKS port.
func startSingFront(stack string, socks int) (func(), error) {
	dir := filepath.Join(*outDir, "sb-front-"+stack)
	_ = os.MkdirAll(dir, 0o755)
	cfg := map[string]any{
		"log": map[string]any{"level": "warn", "output": filepath.Join(dir, "sb.log")},
		"dns": map[string]any{"servers": []any{map[string]any{"type": "tcp", "tag": "remote", "server": "1.1.1.1", "detour": "xray"}}, "final": "remote"},
		"inbounds": []any{map[string]any{"type": "tun", "tag": "tun-in", "interface_name": tunName, "address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			"mtu": 9000, "auto_route": true, "strict_route": true, "stack": stack}},
		"outbounds": []any{
			map[string]any{"type": "socks", "tag": "xray", "server": "127.0.0.1", "server_port": socks, "version": "5"},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"rules": []any{map[string]any{"action": "sniff"}, map[string]any{"protocol": "dns", "action": "hijack-dns"}}, "final": "xray", "auto_detect_interface": true},
	}
	b, _ := json.MarshalIndent(cfg, "", " ")
	path := filepath.Join(dir, "config.json")
	_ = os.WriteFile(path, b, 0o600)
	cmd := exec.Command(filepath.Join(*coreDir, "sing-box.exe"), "run", "-c", path)
	out, _ := os.Create(filepath.Join(dir, "stdout.log"))
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop := func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		out.Close()
		waitFor(10*time.Second, func() bool { return !adapterExists(tunName) })
	}
	if !waitFor(15*time.Second, func() bool { return adapterUpWithAddr(tunName) }) {
		stop()
		return nil, errors.New("sing-box TUN adapter did not come up")
	}
	time.Sleep(time.Second)
	return stop, nil
}

func adapterUpWithAddr(name string) bool {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && netip.MustParsePrefix("172.19.0.0/30").Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func (h *harness) setLogHook(f func(time.Time, string)) {
	h.mu.Lock()
	h.logHook = f
	h.mu.Unlock()
}
