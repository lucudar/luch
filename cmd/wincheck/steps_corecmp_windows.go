//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"luch/internal/model"
)

var (
	engineFlag  = flag.String("engine", "xray", "requested core: xray|luch")
	enginesFlag = flag.String("engines", "xray luch", "ordered comparison slots, repeated each round (xray xray validates the harness)")
	cmpRounds   = flag.Int("cmp-rounds", 5, "rounds PER slot, minimum 5")
	cmpDownload = flag.Duration("cmp-download", 10*time.Second, "each 1/4 connection download")
)

type cmpRun struct {
	slot, round int
	engine      string
	ks          bool
	servers     map[uint32]bool
}

func cmpEngines() []string {
	e := strings.Fields(*enginesFlag)
	if !expect(len(e) == 2, "comparison slots", "exactly two slots required, got %q", *enginesFlag) {
		return nil
	}
	for _, s := range e {
		if !expect(s == "xray" || s == "luch", "engine argument", "%q", s) {
			return nil
		}
	}
	return e
}

func (r cmpRun) put(op string, values map[string]float64, err error, before, after *cmpIdentity) {
	pids, names := cmpPIDs(r.servers)
	row := cmpSample{Time: time.Now().UTC(), Step: *step, Slot: r.slot, Engine: r.engine, Round: r.round, KillSwitch: r.ks,
		Operation: op, Values: values, PIDs: pids, ProcessNames: names, Before: before, After: after}
	if err != nil {
		row.Error = err.Error()
	}
	b, e := json.Marshal(row)
	if e != nil {
		panic(e)
	}
	f, e := os.OpenFile(filepath.Join(*outDir, *step+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if e != nil {
		panic(e)
	}
	_, e = f.Write(append(b, '\n'))
	if e == nil {
		e = f.Sync()
	}
	_ = f.Close()
	if e != nil {
		panic(e)
	}
}

func cmpWriteSummary() {
	err := cmpSummary(filepath.Join(*outDir, *step+".jsonl"), filepath.Join(*outDir, *step+"-summary.txt"))
	if err != nil {
		fail("summary", "%v", err)
	}
}

func cmpPIDs(servers map[uint32]bool) ([]uint32, []string) {
	var ids []uint32
	names := map[string]bool{}
	for _, p := range processes() {
		if p.Parent == uint32(os.Getpid()) && !servers[p.PID] &&
			(p.Name == "xray.exe" || p.Name == "luch-core.exe" || p.Name == "sing-box.exe") {
			ids = append(ids, p.PID)
			names[p.Name] = true
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var ns []string
	for n := range names {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	return ids, ns
}

func cmpID(servers map[uint32]bool) cmpIdentity {
	pids, _ := cmpPIDs(servers)
	v := cmpIdentity{PIDs: pids}
	if n, err := net.InterfaceByName(tunName); err == nil {
		v.IfIndex = n.Index
		fn := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceIndexToLuid")
		_, _, _ = fn.Call(uintptr(n.Index), uintptr(unsafe.Pointer(&v.LUID)))
	}
	return v
}

// Native process counters avoid spawning PowerShell in a measured window.
func cmpResources(servers map[uint32]bool) map[string]float64 {
	pids, _ := cmpPIDs(servers)
	m := map[string]float64{"rss_bytes": 0, "private_bytes": 0, "handles": 0, "threads": 0, "cpu_seconds": cpuOf(pids).Seconds(), "processes": float64(len(pids))}
	memFn := windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo")
	handleFn := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")
	// PROCESS_MEMORY_COUNTERS_EX, pointer-sized counters on windows/amd64.
	type counters struct {
		CB, Faults                                                                    uint32
		PeakWS, WS, PeakPaged, Paged, PeakNonPaged, NonPaged, Page, PeakPage, Private uintptr
	}
	for _, pid := range pids {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
		if err != nil {
			fail("process counters", "PID %d: %v", pid, err)
			continue
		}
		var c counters
		c.CB = uint32(unsafe.Sizeof(c))
		ok, _, err := memFn.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(c.CB))
		if ok == 0 {
			fail("memory counters", "PID %d: %v", pid, err)
		}
		m["rss_bytes"] += float64(c.WS)
		m["private_bytes"] += float64(c.Private)
		var handles uint32
		ok, _, err = handleFn.Call(uintptr(h), uintptr(unsafe.Pointer(&handles)))
		if ok == 0 {
			fail("handle counters", "PID %d: %v", pid, err)
		}
		m["handles"] += float64(handles)
		windows.CloseHandle(h)
	}
	// Thread count is in PROCESSENTRY32 but the existing processes() helper
	// intentionally exposes only the fields other steps need.
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err == nil {
		defer windows.CloseHandle(snap)
		var pe windows.ProcessEntry32
		pe.Size = uint32(unsafe.Sizeof(pe))
		for e := windows.Process32First(snap, &pe); e == nil; e = windows.Process32Next(snap, &pe) {
			for _, p := range pids {
				if p == pe.ProcessID {
					m["threads"] += float64(pe.Threads)
				}
			}
		}
	}
	return m
}

type cmpFixture struct {
	a, b    *testServer
	net     benchNet
	direct  string
	servers map[uint32]bool
	idx     int
}

func cmpFixtures() *cmpFixture {
	phys, ip, idx := physical()
	if !ip.IsValid() {
		panic("physical IPv4 required")
	}
	// bulk has HTTPS /s and HTTP /dl. The TLS certificate is generated
	// locally and used ONLY as an untrusted functional fixture.
	bulk := startBulk(filepath.Join(*outDir, "cmp-bulk"))
	tcp, udp, err := startReauthSources(ip)
	if err != nil {
		panic(err)
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		panic(err)
	}
	atCleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()
	echoPort := ln.Addr().(*net.TCPAddr).Port
	makeServer := func(label string) *testServer {
		port := freePort()
		dir := filepath.Join(*outDir, "cmp-server-"+label)
		_ = os.MkdirAll(dir, 0o755)
		allow := []any{map[string]any{"action": "allow", "ip": []string{ip.String(), "127.0.0.0/8"}}}
		sink := func(tag string, p int) any {
			return map[string]any{"tag": tag, "protocol": "freedom", "settings": map[string]any{
				"redirect": net.JoinHostPort(ip.String(), fmt.Sprint(p)), "firewall": allow}}
		}
		cfg := map[string]any{
			"log": map[string]any{"loglevel": "warning", "access": filepath.Join(dir, "access.log"), "error": filepath.Join(dir, "error.log")},
			"inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "vless",
				"settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}, "decryption": "none"}}},
			"outbounds": []any{
				map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "UseIPv4"},
					"streamSettings": map[string]any{"sockopt": map[string]any{"interface": phys}}},
				sink("bulk", bulk.port), sink("https", bulk.tlsPort), sink("stream", tcp), sink("udp", udp), sink("echo", echoPort)},
			"routing": map[string]any{"rules": []any{
				map[string]any{"type": "field", "ip": []string{reauthTarget}, "port": "80", "outboundTag": "bulk"},
				map[string]any{"type": "field", "ip": []string{reauthTarget}, "port": "443", "outboundTag": "https"},
				map[string]any{"type": "field", "ip": []string{reauthTarget}, "port": "81", "outboundTag": "stream"},
				map[string]any{"type": "field", "ip": []string{reauthTarget}, "port": "7", "network": "udp", "outboundTag": "udp"},
				map[string]any{"type": "field", "ip": []string{reauthTarget}, "port": "8", "network": "tcp", "outboundTag": "echo"}}},
			"dns": map[string]any{"servers": []string{"1.1.1.1"}},
		}
		b, _ := json.Marshal(cfg)
		path := filepath.Join(dir, "config.json")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			panic(err)
		}
		out, err := os.Create(filepath.Join(dir, "stdout.log"))
		if err != nil {
			panic(err)
		}
		cmd := exec.Command(filepath.Join(*coreDir, "xray.exe"), "run", "-c", path)
		cmd.Stdout = out
		cmd.Stderr = out
		if err := cmd.Start(); err != nil {
			panic(err)
		}
		atCleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); out.Close() })
		if !waitFor(10*time.Second, func() bool {
			c, e := net.DialTimeout("tcp4", net.JoinHostPort(ip.String(), fmt.Sprint(port)), time.Second)
			if e == nil {
				c.Close()
			}
			return e == nil
		}) {
			panic("fixture server not listening")
		}
		link := fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=none&type=tcp#%s", testUUID, ip, port, url.PathEscape("Comparison "+label))
		return &testServer{cmd: cmd, log: filepath.Join(dir, "access.log"), link: link}
	}
	a, b := makeServer("A"), makeServer("B")
	return &cmpFixture{a: a, b: b, net: benchNet{base: "http://" + reauthTarget, baseS: "https://" + reauthTarget},
		direct: ln.Addr().String(), servers: map[uint32]bool{a.pid(): true, b.pid(): true}, idx: idx}
}

func (f *cmpFixture) harness(engine string, ks bool) (*harness, model.Server, model.Server) {
	*engineFlag = engine
	h := newHarness("tun", ks)
	a, err := h.importLink(f.a.link)
	if err != nil {
		panic(err)
	}
	b, err := h.importLink(f.b.link)
	if err != nil {
		panic(err)
	}
	return h, a, b
}

// cmpOn measures a real UI operation, not a core subprocess start. Settings
// reconnect asynchronously; waitOn watches the next status event in either case.
func (r cmpRun) on(h *harness, f *cmpFixture, op string, srv *testServer, action func() error) bool {
	stopTrace := r.trace(op)
	defer stopTrace()
	before := cmpID(r.servers)
	prev := h.onCount()
	mark := srv.logSize()
	t := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan time.Time, 1)
	go func() {
		tr := f.net.transport(false)
		defer tr.CloseIdleConnections()
		cl := &http.Client{Transport: tr, Timeout: 2 * time.Second}
		for ctx.Err() == nil {
			req, _ := http.NewRequestWithContext(ctx, "GET", f.net.baseS+"/s", nil)
			resp, e := cl.Do(req)
			if e == nil {
				resp.Body.Close()
				if resp.StatusCode == 204 && srv.sawAfter(mark, reauthTarget+":443") {
					first <- time.Now()
					return
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	err := action()
	if err != nil {
		r.operationFailure(op, err, before)
		fail("operation "+op, "%v", err)
		return false
	}
	probe, ok := h.waitOn(prev, 60*time.Second)
	if !expect(ok, "status on "+op, "engine %s slot %d: %+v", r.engine, r.slot, h.app.GetStatus()) {
		r.operationFailure(op, fmt.Errorf("no fresh on status: %+v", h.app.GetStatus()), before)
		return false
	}
	// The concurrent request loop starts at the click, including any pre-on
	// availability; require the selected server's access log, not just a reply.
	var firstAt time.Time
	select {
	case firstAt = <-first:
	case <-time.After(20 * time.Second):
		err = fmt.Errorf("no HTTPS success on selected server")
	}
	after := cmpID(r.servers)
	m := map[string]float64{"on_ms": ms(probe.at.Sub(t)), "attempts": 1, "failures": 0, "tun_probe_disappeared": 0}
	if !firstAt.IsZero() {
		m["https_ms"] = ms(firstAt.Sub(t))
	}
	if !expect(err == nil, "local HTTPS "+op, "%v", err) {
		m["failures"] = 1
		r.put(op, m, err, &before, &after)
		return false
	}
	if !expect(waitFor(3*time.Second, func() bool { return srv.sawAfter(mark, reauthTarget+":443") }), "selected server path "+op, "traffic recorded on the selected server") {
		m["failures"] = 1
		r.put(op, m, fmt.Errorf("selected server saw no HTTPS"), &before, &after)
		return false
	}
	if !reflect.DeepEqual(before.PIDs, after.PIDs) {
		m["process_changed"] = 1
	} else {
		m["process_changed"] = 0
	}
	if op == "forced_restart" && !expect(m["process_changed"] == 1, "forced restart changes the process", "engine=%s before=%v after=%v", r.engine, before.PIDs, after.PIDs) {
		m["failures"] = 1
		r.put(op, m, fmt.Errorf("fixed-inbounds change did not restart the process"), &before, &after)
		return false
	}
	if before.IfIndex != after.IfIndex || before.LUID != after.LUID {
		m["adapter_identity_changed"] = 1
	} else {
		m["adapter_identity_changed"] = 0
	}
	r.put(op, m, nil, &before, &after)
	return true
}

func cmpRoute(h *harness, serial int) error {
	s := h.app.GetSettings()
	// Replace just our rule, so the measured change is always one added site
	// rule and does not accidentally turn into an ever-growing config benchmark.
	s.SiteRules = []model.SiteRule{{Value: fmt.Sprintf("cmp-%d.invalid", serial), Action: "direct"}}
	return h.app.SaveSettings(s)
}

type cmpEcho struct {
	conn   net.Conn
	broken atomic.Bool
	stop   chan struct{}
	done   chan struct{}
}

func cmpOpenEcho(addr string, direct bool) *cmpEcho {
	c, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		fail("echo precondition", "%s: %v", addr, err)
		return nil
	}
	isTun := inTunNet(c.LocalAddr().String())
	if !expect(isTun != direct, "echo path", "direct=%v local=%s target=%s", direct, c.LocalAddr(), addr) {
		c.Close()
		return nil
	}
	e := &cmpEcho{conn: c, stop: make(chan struct{}), done: make(chan struct{})}
	// Complete one transaction synchronously to prove the socket is healthy
	// before the change (a successful TCP handshake alone is insufficient).
	tick := func() bool {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		b := []byte("luch-cmp-echo")
		if _, err := c.Write(b); err != nil {
			return false
		}
		got := make([]byte, len(b))
		_, err := io.ReadFull(c, got)
		return err == nil && string(got) == string(b)
	}
	if !tick() {
		fail("echo precondition", "no initial echo on %s", addr)
		c.Close()
		return nil
	}
	go func() {
		defer close(e.done)
		for {
			select {
			case <-e.stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
			if !tick() {
				e.broken.Store(true)
				return
			}
		}
	}()
	return e
}

func (r cmpRun) change(h *harness, f *cmpFixture, op string, srv *testServer, action func() error) bool {
	var echoes [2][]*cmpEcho
	for k, addr := range []string{f.direct, net.JoinHostPort(reauthTarget, "8")} {
		for i := 0; i < 4; i++ {
			if e := cmpOpenEcho(addr, k == 0); e != nil {
				echoes[k] = append(echoes[k], e)
			}
		}
	}
	// Existing UDP echo implementation counts losses across the whole change,
	// including pre/post controls, without reopening the UDP socket.
	var sent, lost int
	var udpErr error
	udpDone := make(chan struct{})
	udpStop := make(chan struct{})
	go func() { defer close(udpDone); sent, lost, udpErr = cmpUDP(udpStop) }()
	time.Sleep(200 * time.Millisecond)
	ok := r.on(h, f, op, srv, action)
	time.Sleep(500 * time.Millisecond)
	close(udpStop)
	<-udpDone
	m := map[string]float64{"udp_sent": float64(sent), "udp_lost": float64(lost)}
	for k, es := range echoes {
		dead := 0
		for _, e := range es {
			close(e.stop)
			<-e.done
			e.conn.Close()
			if e.broken.Load() {
				dead++
			}
		}
		name := []string{"direct", "proxy"}[k]
		m[name+"_opened"] = float64(len(es))
		m[name+"_broken"] = float64(dead)
	}
	r.put(op+"_flows", m, udpErr, nil, nil)
	if udpErr != nil {
		fail("UDP precondition", "%v", udpErr)
	}
	return ok
}

func (r cmpRun) changeOrRecover(h *harness, f *cmpFixture, op string, srv *testServer, serverID string, action func() error) bool {
	if r.change(h, f, op, srv, action) {
		return true
	}
	// The measured attempt stays failed and keeps the job red. A single,
	// separately labeled connect only permits the remaining planned attempts.
	return r.on(h, f, "recovery_connect", srv, func() error { return h.app.Connect(serverID) })
}

func cmpUDP(stop <-chan struct{}) (sent, lost int, err error) {
	c, err := net.Dial("udp4", net.JoinHostPort(reauthTarget, "7"))
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	// One numbered datagram at a time; no re-open after a switch. Loss is data.
	for {
		select {
		case <-stop:
			return sent, lost, nil
		default:
		}
		sent++
		b := []byte(fmt.Sprintf("cmp-%08d", sent))
		_ = c.SetDeadline(time.Now().Add(250 * time.Millisecond))
		if _, e := c.Write(b); e != nil {
			lost++
		} else {
			buf := make([]byte, 64)
			n, e := c.Read(buf)
			if e != nil || string(buf[:n]) != string(b) {
				lost++
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Physical-egress canary: sniff (never divert/drop) packets to one public test
// destination on the physical interface while the same process sends bound UDP.
// A pre-session positive control must be seen or the run fails closed.
type cmpLeak struct {
	h             windows.Handle
	closeFn       *windows.LazyProc
	count         atomic.Int64
	tcpCount      atomic.Int64
	udpCount      atomic.Int64
	canaryMu      sync.Mutex
	canaries      []cmpCanary
	proxyCanaries []cmpCanary
	canaryLog     *os.File
	done          chan struct{}
	stop          chan struct{}
	sendDone      chan struct{}
}

func cmpLeakStart(idx int) *cmpLeak {
	return cmpLeakStartProtocols(idx, false)
}

func cmpLeakStartProtocols(idx int, tcp bool) *cmpLeak {
	dll := windows.NewLazyDLL(filepath.Join(*windivertDir, "WinDivert.dll"))
	open := dll.NewProc("WinDivertOpen")
	if err := open.Find(); err != nil {
		panic(err)
	}
	filter := fmt.Sprintf("outbound and !loopback and ifIdx == %d and ip.DstAddr == 1.2.3.5 and udp.DstPort == 45979", idx)
	if tcp {
		filter = fmt.Sprintf("outbound and !loopback and ifIdx == %d and ((ip.DstAddr == 1.2.3.5 and (udp.DstPort == 45979 or tcp.DstPort == 45979)) or (ip.DstAddr == %s and tcp.DstPort == 443))", idx, reauthTarget)
	}
	p, _ := windows.BytePtrFromString(filter)
	// SNIFF | RECV_ONLY: the monitor cannot conceal a leak by dropping packets.
	v, _, err := open.Call(uintptr(unsafe.Pointer(p)), 0, 0, 1|4)
	if windows.Handle(v) == windows.InvalidHandle {
		panic(fmt.Sprintf("leak monitor: %v", err))
	}
	l := &cmpLeak{h: windows.Handle(v), closeFn: dll.NewProc("WinDivertClose"), done: make(chan struct{}), stop: make(chan struct{}), sendDone: make(chan struct{})}
	if tcp {
		l.canaryLog, err = os.OpenFile(filepath.Join(*outDir, "kspaths-canaries.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			panic(err)
		}
	}
	recv := dll.NewProc("WinDivertRecv")
	go func() {
		defer close(l.done)
		buf := make([]byte, 65599)
		for {
			var got uint32
			var addr [80]byte
			ok, _, _ := recv.Call(uintptr(l.h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&got)), uintptr(unsafe.Pointer(&addr[0])))
			if ok == 0 {
				return
			}
			l.count.Add(1)
			if got >= 20 {
				if tcp {
					sample := cmpCanary{QPC: int64(binary.LittleEndian.Uint64(addr[:8])), Protocol: buf[9]}
					proxyAware := net.IP(buf[16:20]).String() == reauthTarget
					l.canaryMu.Lock()
					if proxyAware {
						l.proxyCanaries = append(l.proxyCanaries, sample)
					} else {
						l.canaries = append(l.canaries, sample)
					}
					l.canaryMu.Unlock()
					b, _ := json.Marshal(struct {
						cmpCanary
						ProxyAware bool `json:"proxy_aware,omitempty"`
					}{sample, proxyAware})
					if _, e := l.canaryLog.Write(append(b, '\n')); e != nil {
						fail("canary trace", "%v", e)
					}
					if proxyAware {
						continue
					}
				}
				switch buf[9] {
				case 6:
					l.tcpCount.Add(1)
				case 17:
					l.udpCount.Add(1)
				}
			}
		}
	}()
	go func() {
		defer close(l.sendDone)
		d := boundDialer(idx)
		for {
			select {
			case <-l.stop:
				return
			default:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			c, e := d.DialContext(ctx, "udp4", "1.2.3.5:45979")
			cancel()
			if e == nil {
				_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
				_, _ = c.Write([]byte("Luch safety canary"))
				c.Close()
			}
			if tcp {
				ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
				c, e := d.DialContext(ctx, "tcp4", "1.2.3.5:45979")
				cancel()
				if e == nil {
					c.Close()
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	atCleanup(l.close)
	return l
}
func (l *cmpLeak) close() {
	select {
	case <-l.stop:
		return
	default:
		close(l.stop)
	}
	<-l.sendDone
	l.closeFn.Call(uintptr(l.h))
	<-l.done
	if l.canaryLog != nil {
		_ = l.canaryLog.Sync()
		_ = l.canaryLog.Close()
	}
}
func cmpQPC() int64 {
	var value int64
	ok, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryPerformanceCounter").Call(uintptr(unsafe.Pointer(&value)))
	if ok == 0 {
		panic(err)
	}
	return value
}

func cmpQPCFrequency() int64 {
	var value int64
	ok, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryPerformanceFrequency").Call(uintptr(unsafe.Pointer(&value)))
	if ok == 0 || value <= 0 {
		panic(err)
	}
	return value
}

func (l *cmpLeak) window(start, end int64) (int64, int64) {
	// Allow the receive goroutine to drain packets already timestamped by the
	// driver. Future packets cannot enter this half-open captured-time window.
	time.Sleep(200 * time.Millisecond)
	l.canaryMu.Lock()
	defer l.canaryMu.Unlock()
	return cmpCanaryWindow(l.canaries, start, end)
}

func (l *cmpLeak) proxyWindow(start, end int64) int64 {
	l.canaryMu.Lock()
	defer l.canaryMu.Unlock()
	tcp, _ := cmpCanaryWindow(l.proxyCanaries, start, end)
	return tcp
}
func (l *cmpLeak) control() bool {
	return expect(waitFor(5*time.Second, func() bool { return l.count.Load() > 0 }), "leak monitor positive control", "physical IPv4 canaries must be observable with no VPN")
}
func (l *cmpLeak) controlBoth() bool {
	return expect(waitFor(5*time.Second, func() bool {
		return l.tcpCount.Load() > 0 && l.udpCount.Load() > 0
	}), "TCP and UDP leak monitor positive control", "both physical IPv4 canaries must be observable without VPN")
}

func corecmpStep() {
	if !expect(isAdmin(), "elevated", "real Windows TUN measurement") {
		return
	}
	es := cmpEngines()
	if es == nil {
		return
	}
	if err := cmpRecover(filepath.Join(*outDir, "corecmp.jsonl")); err != nil {
		panic(err)
	}
	if !expect(*cmpRounds >= 5, "round count", "minimum five per slot") || !expect(*cmpDownload >= 2*time.Second, "download duration", "%s", *cmpDownload) {
		return
	}
	f := cmpFixtures()
	// A one-byte MTU change changes fixed inbounds, which Session.Apply must
	// reject with ErrRestart. Throughput is measured BEFORE this restart phase.
	var forcedMTU atomic.Int64
	forcedMTU.Store(9000)
	previousBuildHook := buildHook
	buildHook = func(cfg []byte) []byte {
		if previousBuildHook != nil {
			cfg = previousBuildHook(cfg)
		}
		return setTunMTU(cfg, int(forcedMTU.Load()))
	}
	defer func() { buildHook = previousBuildHook }()
	defer cmpWriteSummary()
	for round := 1; round <= *cmpRounds; round++ {
		for slot, eng := range es {
		sessions:
			for _, ks := range []bool{false, true} {
				forcedMTU.Store(9000)
				r := cmpRun{slot: slot + 1, round: round, engine: eng, ks: ks, servers: f.servers}
				leak := cmpLeakStart(f.idx)
				if !leak.control() {
					leak.close()
					return
				}
				h, a, b := f.harness(eng, ks)
				if !r.on(h, f, "connect", f.a, func() error { return h.app.Connect(a.ID) }) {
					leak.close()
					h.close()
					continue sessions
				}
				// Allow pre-session canaries already queued at NETWORK to drain
				// before the measured protected interval begins.
				time.Sleep(300 * time.Millisecond)
				baseline := leak.count.Load()
				endSession := func() {
					h.checkOnOrder(fmt.Sprintf("slot %d round %d ks=%v", slot+1, round, ks))
					packets := leak.count.Load() - baseline
					r.put("session_safety", map[string]float64{"physical_canary_packets": float64(packets)}, nil, nil, nil)
					if ks {
						expect(packets == 0, "no physical-egress canary during protected session", "%d leaked packets", packets)
					}
					leak.close()
					h.close()
				}
				r.put("after_connect", cmpResources(f.servers), nil, nil, nil)
				if !r.changeOrRecover(h, f, "switch_A_B", f.b, b.ID, func() error { return h.app.Connect(b.ID) }) ||
					!r.changeOrRecover(h, f, "switch_B_A", f.a, a.ID, func() error { return h.app.Connect(a.ID) }) ||
					!r.changeOrRecover(h, f, "route_change", f.a, a.ID, func() error { return cmpRoute(h, round) }) {
					endSession()
					continue sessions
				}
				for _, n := range []int{1, 4} {
					c0 := cpuOf(cmpID(f.servers).PIDs)
					t := time.Now()
					steady, total, err := f.net.download(n, *cmpDownload)
					res := cmpResources(f.servers)
					res["mbps"] = steady
					res["total_mbps"] = total
					res["cpu_percent"] = float64(cpuOf(cmpID(f.servers).PIDs)-c0) / float64(time.Since(t)) * 100
					r.put(fmt.Sprintf("download_%d", n), res, err, nil, nil)
					expect(err == nil && total > 0, "throughput harness", "%d connections: %.2f Mbit/s, %v", n, total, err)
				}
				// Twenty total server switches (two above plus eighteen here).
				for i := 0; i < 18; i++ {
					s, srv := b, f.b
					if i%2 == 1 {
						s, srv = a, f.a
					}
					if !r.changeOrRecover(h, f, "endurance_switch", srv, s.ID, func() error { return h.app.Connect(s.ID) }) {
						endSession()
						continue sessions
					}
				}
				r.put("after_20_switches", cmpResources(f.servers), nil, nil, nil)
				for i := 0; i < 20; i++ {
					mtu := int64(8999)
					if i%2 == 1 {
						mtu = 9000
					}
					ok := r.changeOrRecover(h, f, "forced_restart", f.a, a.ID, func() error {
						forcedMTU.Store(mtu)
						return cmpRoute(h, round*1000+slot*100+i+100)
					})
					if !ok {
						endSession()
						continue sessions
					}
				}
				r.put("after_20_forced_restarts", cmpResources(f.servers), nil, nil, nil)
				endSession()
				cmpWriteSummary()
			}
		}
	}
}
