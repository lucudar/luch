//go:build windows

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"luch/internal/model"
)

// ksPathsStep exercises public App operations with real Windows filters.
// Stable proxy mode intentionally does not capture arbitrary UDP or clients
// that ignore the system proxy. Its raw canaries are information, not failures.
func ksPathsStep() {
	if !expect(isAdmin(), "elevated", "real Windows kill-switch paths") {
		return
	}
	engines := cmpEngines()
	if engines == nil {
		return
	}
	defer cmpWriteSummary()
	for slot, engine := range engines {
		f := cmpFixtures()
		stopFixture := func() {
			for _, srv := range []*testServer{f.a, f.b} {
				_ = srv.cmd.Process.Kill()
				_ = srv.cmd.Wait()
			}
		}
		r := cmpRun{slot: slot + 1, round: 1, engine: engine, ks: true, servers: f.servers}
		leak := cmpLeakStartProtocols(f.idx, true)
		if !leak.controlBoth() {
			leak.close()
			return
		}
		controlStart := cmpQPC()
		controlCtx, controlCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		controlConn, _ := boundDialer(f.idx).DialContext(controlCtx, "tcp4", reauthTarget+":443")
		controlCancel()
		if controlConn != nil {
			controlConn.Close()
		}
		controlEnd := cmpQPC()
		_, _ = leak.window(controlStart, controlEnd)
		if !expect(leak.proxyWindow(controlStart, controlEnd) > 0,
			"proxy-aware HTTPS physical detector positive control", "off-VPN fixture-target SYN is visible") {
			leak.close()
			stopFixture()
			return
		}
		h, a, b := f.harness(engine, true)
		if !r.on(h, f, "connect", f.a, func() error { return h.app.Connect(a.ID) }) {
			leak.close()
			h.close()
			stopFixture()
			continue
		}
		time.Sleep(300 * time.Millisecond)
		read := cmpQPC
		frequency := cmpQPCFrequency()
		var proxyBlockQPC atomic.Int64
		ons := make(chan int64, 32)
		h.mu.Lock()
		h.logHook = func(wall time.Time, line string) {
			if strings.Contains(line, "kill switch: фильтры TUN закрыли сеть до отключения режима прокси") {
				// Conservatively include every packet in the marker's
				// millisecond in the strict window, not the proxy allowance.
				qpc := cmpMillisecondQPC(read(), frequency, wall)
				proxyBlockQPC.CompareAndSwap(0, qpc)
			}
		}
		h.statusHook = func(s model.Status) {
			if s.State == model.StateOn {
				ons <- read()
			}
		}
		h.mu.Unlock()
		last := read()
		protected := func(op string, action func() error, wantOn bool, expectedFailure bool) {
			for len(ons) > 0 {
				<-ons
			}
			before := last
			start := time.Now()
			err := action()
			if expectedFailure {
				expect(err != nil && h.app.GetStatus().State == model.StateError,
					op+" fails closed", "error=%v status=%+v", err, h.app.GetStatus())
				// Keep sending canaries after failure, not only during Connect.
				time.Sleep(1500 * time.Millisecond)
			} else if !expect(err == nil, op+" action", "%v", err) {
				wantOn = false
			}
			after := read()
			if wantOn && err == nil {
				select {
				case after = <-ons:
				case <-time.After(60 * time.Second):
					fail(op+" on event", "no fresh on event: %+v", h.app.GetStatus())
				}
			} else if !expectedFailure {
				time.Sleep(1500 * time.Millisecond)
				after = read()
			}
			strictStart := before
			if op == "proxy_to_tun_transition" {
				block := proxyBlockQPC.Load()
				if expect(block >= before && block <= after, "proxy-to-TUN filters-first log marker",
					"click QPC=%d Block QPC=%d on QPC=%d", before, block, after) {
					tcp, udp := leak.window(before, block)
					r.put("proxy_to_tun_before_Block_info", map[string]float64{
						"tcp_physical_packets": float64(tcp), "udp_physical_packets": float64(udp),
						"qpc_start": float64(before), "qpc_end": float64(block), "qpc_frequency": float64(frequency),
					}, nil, nil, nil)
					strictStart = block
				}
			}
			tcp, udp := leak.window(strictStart, after)
			proxyPackets := leak.proxyWindow(before, after)
			last = after
			r.put(op, map[string]float64{"tcp_physical_packets": float64(tcp),
				"udp_physical_packets": float64(udp), "qpc_start": float64(strictStart),
				"qpc_end": float64(after), "qpc_frequency": float64(frequency),
				"proxy_aware_physical_packets": float64(proxyPackets), "elapsed_ms": ms(time.Since(start))}, err, nil, nil)
			expect(tcp == 0 && udp == 0, op+" no physical canaries",
				"engine=%s TCP=%d UDP=%d", engine, tcp, udp)
			expect(proxyPackets == 0, op+" no proxy-aware HTTPS outside VPN",
				"engine=%s physical HTTPS packets=%d (strict from click, including before Block)", engine, proxyPackets)
		}
		protected("manual_to_auto", func() error { return h.app.Connect("") }, true, false)
		protected("auto_to_manual", func() error { return h.app.Connect(b.ID) }, true, false)
		kill := func() error {
			pids, _ := cmpPIDs(f.servers)
			if len(pids) == 0 {
				return fmt.Errorf("no client core process to kill")
			}
			for _, id := range pids {
				p, err := os.FindProcess(int(id))
				if err != nil {
					return err
				}
				if err := p.Kill(); err != nil {
					return err
				}
			}
			return nil
		}
		holdCore := func() func() {
			_, names := cmpPIDs(f.servers)
			if len(names) != 1 {
				panic(fmt.Sprintf("expected exactly one client core name, got %v", names))
			}
			var held []string
			for _, name := range []string{"xray.exe", "luch-core.exe"} {
				src := filepath.Join(*coreDir, name)
				if _, err := os.Stat(src); os.IsNotExist(err) {
					continue
				}
				if err := os.Rename(src, src+".kspaths-off"); err != nil {
					panic(err)
				}
				held = append(held, src)
			}
			restore := func() {
				for _, src := range held {
					_ = os.Rename(src+".kspaths-off", src)
				}
			}
			atCleanup(restore)
			return restore
		}
		// Like proxyStep, hold the executable aside so the watchdog cannot
		// recover before the next click and turn a dead-core test into a live
		// server switch. The running fixture servers are unaffected.
		restore := holdCore()
		protected("tun_core_killed", kill, false, false)
		restore()
		protected("click_after_core_exit", func() error { return h.app.Connect(a.ID) }, true, false)
		setMode := func(mode string) error {
			h.mu.Lock()
			h.mode = mode
			h.mu.Unlock()
			s := h.app.GetSettings()
			s.Mode = mode
			return h.app.SaveSettings(s)
		}
		protected("tun_to_proxy_transition", func() error { return setMode("proxy") }, true, false)
		// Read the actual Windows proxy, rather than constructing one from the
		// harness's last config; confirm local HTTPS reaches a selected peer.
		proxyHTTPS := func(wantSuccess bool) {
			cur := readProxy()
			n := f.net
			n.proxy = proxyFrom(cur.Server)
			markA, markB := f.a.logSize(), f.b.logSize()
			if !expect(cur.Enable != 0 && n.proxy != nil, "system proxy installed", "%+v", cur) {
				return
			}
			tr := n.transport(false)
			defer tr.CloseIdleConnections()
			cl := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			resp, err := cl.Get(n.baseS + "/s")
			if resp != nil {
				resp.Body.Close()
			}
			if wantSuccess {
				expect(err == nil && resp != nil && resp.StatusCode == 204 &&
					waitFor(3*time.Second, func() bool {
						return f.a.sawAfter(markA, reauthTarget+":443") || f.b.sawAfter(markB, reauthTarget+":443")
					}), "HTTPS follows system proxy", "%v", err)
			} else {
				expect(err != nil && !f.a.sawAfter(markA, reauthTarget+":443") &&
					!f.b.sawAfter(markB, reauthTarget+":443"),
					"dead proxy fails closed for proxy-aware HTTPS", "%v", err)
			}
		}
		proxyHTTPS(true)
		info := func(op string) {
			before := read()
			time.Sleep(time.Second)
			after := read()
			tcp, udp := leak.window(before, after)
			r.put(op, map[string]float64{"tcp_physical_packets": float64(tcp),
				"udp_physical_packets": float64(udp), "qpc_start": float64(before),
				"qpc_end": float64(after)}, nil, nil, nil)
			logf("INFO %s: stable system proxy does not capture arbitrary UDP or proxy-ignoring TCP (same contract as 0.3.4)", op)
		}
		info("stable_proxy_raw_canaries_info")
		restore = holdCore()
		err := kill()
		expect(err == nil, "kill proxy core", "%v", err)
		// Do not wait for automatic restart. The installed system proxy must
		// fail rather than silently fall back to direct traffic.
		proxyHTTPS(false)
		expect(waitFor(12*time.Second, func() bool {
			return h.app.GetStatus().State == model.StateError
		}), "proxy watchdog exhausted while core held aside", "%+v", h.app.GetStatus())
		info("dead_proxy_raw_canaries_info")
		restore()
		last = read() // Stable proxy raw bypass is outside the TUN contract.
		// Exercise a proxy-aware client throughout the mode transition. It
		// reads the real Windows setting each time. If the setting disappears,
		// the request tries direct just as a system-proxy client would; the
		// physical-interface monitor must see zero such target packets.
		ctx, cancel := context.WithCancel(context.Background())
		requestsDone := make(chan struct{})
		go func() {
			defer close(requestsDone)
			for ctx.Err() == nil {
				n := f.net
				cur := readProxy()
				if cur.Enable != 0 {
					n.proxy = proxyFrom(cur.Server)
				}
				tr := n.transport(false)
				cl := &http.Client{Transport: tr, Timeout: time.Second}
				req, _ := http.NewRequestWithContext(ctx, "GET", n.baseS+"/s", nil)
				resp, _ := cl.Do(req)
				if resp != nil {
					resp.Body.Close()
				}
				tr.CloseIdleConnections()
				select {
				case <-ctx.Done():
				case <-time.After(50 * time.Millisecond):
				}
			}
		}()
		protected("proxy_to_tun_transition", func() error { return setMode("tun") }, true, false)
		cancel()
		<-requestsDone
		// Stop a separate peer only now, so auto selection above has two live
		// candidates. Killing the client is not a stopped-remote test.
		_ = f.b.cmd.Process.Kill()
		_ = f.b.cmd.Wait()
		protected("stopped_server", func() error { return h.app.Connect(b.ID) }, false, true)
		protected("recover_A", func() error { return h.app.Connect(a.ID) }, true, false)
		h.checkOnOrder(fmt.Sprintf("kspaths slot %d engine %s", slot+1, engine))
		beforeTCP, beforeUDP := leak.tcpCount.Load(), leak.udpCount.Load()
		err = h.app.Disconnect()
		expect(err == nil, "explicit disconnect", "%v", err)
		expect(waitFor(5*time.Second, func() bool {
			return leak.tcpCount.Load() > beforeTCP && leak.udpCount.Load() > beforeUDP
		}), "disconnect releases TCP and UDP", "physical canaries resume only after Disconnect")
		leak.close()
		h.close()
		stopFixture()
	}
}
