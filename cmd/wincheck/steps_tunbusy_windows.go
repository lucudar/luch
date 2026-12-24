package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"luch/internal/model"
)

// busyName: the other program's adapter that holds Luch's first TUN subnet.
const busyName = "LuchBusy"

// tunBusyStep: 172.19.0.1, the TUN address Luch always used up to 0.3.2, is taken by another
// adapter before connecting, as Hyper-V/WSL/Docker NAT networks ("vEthernet (nat)" had
// 172.19.0.1/20 on the runner of run 51673583800) or another sing-box based client do on
// real PCs. TUN must still come up, through Xray and through sing-box, with and without the
// kill switch; traffic and DNS go through it; after "disconnect" everything is back and the
// other adapter keeps its address. With 0.3.2's fixed subnet the connect fails here.
func tunBusyStep() {
	if !expect(isAdmin(), "elevated", "TUN needs administrator rights: %v", isAdmin()) {
		return
	}
	phys, ip, idx := physical()
	logf("physical adapter %q %s index %d", phys, ip, idx)
	if !ip.IsValid() {
		fail("physical adapter", "no IPv4 on %q", phys)
		return
	}
	bound := boundDialer(idx)
	stop, err := occupyFirstSubnet()
	if !expect(err == nil, "172.19.0.1 taken by another adapter", "%v", err) {
		dumpNet()
		return
	}
	atCleanup(stop)
	logf("other adapter %q holds %v", busyName, adapterAddrs(busyName))

	for _, sing := range []bool{false, true} {
		label := "Xray"
		var srv *testServer
		if sing {
			label = "sing-box"
			srv = startSingServer(phys, ip)
		} else {
			srv = startXrayServer(phys, ip)
		}
		h := newHarness("tun", false)
		var logMu sync.Mutex
		var lines []string
		h.setLogHook(func(_ time.Time, l string) { logMu.Lock(); lines = append(lines, l); logMu.Unlock() })
		s, err := h.importLink(srv.link)
		if !expect(err == nil, label+": import link", "%v", err) {
			h.close()
			continue
		}
		if sing {
			expect(s.Core == model.CoreSingbox, label+": server uses sing-box", "core %q", s.Core)
		}
		t0 := time.Now()
		err = h.app.Connect(s.ID)
		st := h.app.GetStatus()
		if !expect(err == nil && st.State == model.StateOn, label+": connect (TUN) with 172.19.0.1 taken", "%v; status %+v; after %s", err, st, time.Since(t0).Round(time.Millisecond)) {
			dumpNet()
			h.close()
			continue
		}
		a4 := tunAddr4()
		expect(a4.IsValid() && !netip.MustParsePrefix("172.19.0.0/30").Contains(a4.Addr()), label+": TUN took another subnet", "adapter %s, other adapter %v", a4, adapterAddrs(busyName))
		logMu.Lock()
		said := strings.Contains(strings.Join(lines, "\n"), "172.19.0.0/30 занята")
		logMu.Unlock()
		expect(said, label+": log says why the subnet moved", "")
		tunNow(srv, label+" with 172.19.0.1 taken")
		_, local, err := fetch(targetIP, nil, nil)
		la, _ := netip.ParseAddrPort(local)
		expect(err == nil && a4.Contains(la.Addr().Unmap()), label+": HTTPS leaves from the TUN's own subnet", "local %s, TUN %s, %v", local, a4, err)
		checkTunUp(srv, phys, bound, sing)

		// Kill switch: our filters must let the new subnet through and still close bypasses.
		n := h.onCount()
		h.setKillSwitch(true)
		if _, ok := h.waitOn(n, 60*time.Second); expect(ok, label+": reconnect with kill switch, 172.19.0.1 taken", "%+v", h.app.GetStatus()) {
			tunNow(srv, label+" kill switch, 172.19.0.1 taken")
			_, _, err = fetch(targetIP, nil, bound)
			expect(err != nil, label+": kill switch blocks bypass", "HTTPS bound to %s: %v", phys, err)
		}
		_ = h.app.Disconnect()
		st = h.app.GetStatus()
		expect(st.State == model.StateOff && !st.NetBlocked, label+": disconnect", "%+v", st)
		checkTunDown(phys, bound, label+" after disconnect, 172.19.0.1 taken")
		expect(busyHolds(), label+": other adapter keeps 172.19.0.1 after disconnect", "%v", adapterAddrs(busyName))
		h.checkOnOrder("(" + label + ", 172.19.0.1 taken)")
		h.close()
		_ = srv.cmd.Process.Kill()
		_ = srv.cmd.Wait()
	}
}

// occupyFirstSubnet: a sing-box TUN adapter named LuchBusy with 172.19.0.1/20 and
// fdfe:dcba:9876::1/64 and no routes of its own, just holding the addresses.
func occupyFirstSubnet() (func(), error) {
	dir := filepath.Join(*outDir, "busy-adapter")
	_ = os.MkdirAll(dir, 0o755)
	cfg := map[string]any{
		"log": map[string]any{"level": "info", "output": filepath.Join(dir, "sb.log")},
		"inbounds": []any{map[string]any{"type": "tun", "tag": "busy-in", "interface_name": busyName,
			"address": []string{"172.19.0.1/20", "fdfe:dcba:9876::1/64"}, "mtu": 1500, "auto_route": false}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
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
		waitFor(10*time.Second, func() bool { return !adapterExists(busyName) })
	}
	if !waitFor(20*time.Second, busyHolds) {
		stop()
		o, _ := os.ReadFile(filepath.Join(dir, "stdout.log"))
		return nil, errors.New("the other adapter did not get 172.19.0.1: " + oneLine(string(o)))
	}
	return stop, nil
}

func busyHolds() bool {
	for _, p := range adapterAddrs(busyName) {
		if p.Addr() == netip.MustParseAddr("172.19.0.1") {
			return true
		}
	}
	return false
}

func adapterAddrs(name string) []netip.Prefix {
	out, err := ps(fmt.Sprintf("Get-NetIPAddress -InterfaceAlias '%s' -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.IPAddress)/$($_.PrefixLength)\" }", name))
	if err != nil {
		return nil
	}
	var res []netip.Prefix
	for _, f := range strings.Fields(out) {
		if p, err := netip.ParsePrefix(f); err == nil {
			res = append(res, p)
		}
	}
	return res
}
