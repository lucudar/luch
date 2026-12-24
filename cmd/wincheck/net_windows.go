//go:build windows

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"luch/internal/app"
	"luch/internal/prober"
	"luch/internal/routing"
)

const tunName = "Luch"

func isAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// physical is the adapter of the default route (before TUN) and its IPv4 address.
func physical() (string, netip.Addr, int) {
	name := prober.DefaultInterface(tunName)
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return name, netip.Addr{}, 0
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			return name, p.Addr(), ifc.Index
		}
	}
	return name, netip.Addr{}, ifc.Index
}

// boundDialer binds sockets to an interface (IP_UNICAST_IF), as a program that ignores
// routes would: the WFP filters must still stop it.
func boundDialer(ifIndex int) *net.Dialer {
	return &net.Dialer{Timeout: 4 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			var idx [4]byte
			binary.BigEndian.PutUint32(idx[:], uint32(ifIndex))
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, *(*int)(unsafe.Pointer(&idx[0])))
		})
		if err != nil {
			return err
		}
		return serr
	}}
}

// dnsQuery sends one A query for name over UDP to server and waits for any answer.
func dnsQuery(d *net.Dialer, server, name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "udp4", server)
	if err != nil {
		return err
	}
	defer c.Close()
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write(q); err != nil {
		return err
	}
	b := make([]byte, 512)
	n, err := c.Read(b)
	if err != nil {
		return err
	}
	if n < 12 || b[0] != 0x12 || b[1] != 0x34 {
		return errors.New("bad DNS answer")
	}
	return nil
}

// fetch GETs url with the given transport tweaks and reports the local address used.
func fetch(rawURL string, proxy *url.URL, d *net.Dialer) (body string, local string, err error) {
	if d == nil {
		d = &net.Dialer{Timeout: 8 * time.Second}
	}
	tr := &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{}, DisableKeepAlives: true}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	cl := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	req, _ := http.NewRequest("GET", rawURL, nil)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		local = i.Conn.LocalAddr().String()
	}}))
	resp, err := cl.Do(req)
	if err != nil {
		return "", local, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		return string(b), local, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return string(b), local, nil
}

// prepareGeo downloads the built-in profile's databases into the data folder, so the
// engine does not restart the core mid-check after fetching them itself.
func prepareGeo(dataDir string) error {
	p := routing.BuiltIn()
	r, err := routing.Compile(p)
	if err != nil {
		return err
	}
	dir := app.GeoDir(dataDir, p)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	cache := filepath.Join(os.TempDir(), "luch-check-geo")
	_ = os.MkdirAll(cache, 0o755)
	for name, u := range map[string]string{"geoip.dat": r.GeoIPURL, "geosite.dat": r.GeoSiteURL} {
		c := filepath.Join(cache, name)
		if _, err := os.Stat(c); err != nil {
			resp, err := (&http.Client{Timeout: 60 * time.Second}).Get(u)
			if err != nil {
				return err
			}
			b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 {
				return fmt.Errorf("%s: HTTP %d %v", name, resp.StatusCode, err)
			}
			if err := os.WriteFile(c, b, 0o644); err != nil {
				return err
			}
		}
		b, _ := os.ReadFile(c)
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ---- system proxy (HKCU Internet Settings) ----

type proxyState struct {
	Enable uint64
	Server string
}

func readProxy() proxyState {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return proxyState{}
	}
	defer k.Close()
	var s proxyState
	s.Enable, _, _ = k.GetIntegerValue("ProxyEnable")
	s.Server, _, _ = k.GetStringValue("ProxyServer")
	return s
}

// ---- processes ----

type proc struct {
	PID, Parent uint32
	Name        string
}

func processes() []proc {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var out []proc
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		out = append(out, proc{PID: pe.ProcessID, Parent: pe.ParentProcessID, Name: strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))})
	}
	return out
}

// children named name (lower case) of this process.
func children(name string) []uint32 {
	var pids []uint32
	me := uint32(os.Getpid())
	for _, p := range processes() {
		if p.Parent == me && p.Name == name {
			pids = append(pids, p.PID)
		}
	}
	return pids
}

func killPID(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 9)
}

// alive: the process has not exited.
func alive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code == 259 // STILL_ACTIVE
}

func adapterExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

func waitFor(d time.Duration, f func() bool) bool {
	end := time.Now().Add(d)
	for {
		if f() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TUN subnets: since 0.3.3 Luch picks a free one per connect (172.19.0.0/30 first), so the
// checks read it from the adapter. seenTun keeps every prefix seen on it: checks after
// "disconnect" still know what the tunnel's addresses were.
var (
	seenMu  sync.Mutex
	seenTun = []netip.Prefix{netip.MustParsePrefix("172.19.0.0/30"), netip.MustParsePrefix("fdfe:dcba:9876::/126")}
)

// tunAddrs: the Luch adapter's own addresses now (with prefix length), recorded in seenTun.
func tunAddrs() []netip.Prefix {
	ifc, err := net.InterfaceByName(tunName)
	if err != nil {
		return nil
	}
	addrs, _ := ifc.Addrs()
	var out []netip.Prefix
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits())
		out = append(out, p)
		seenMu.Lock()
		known := false
		for _, s := range seenTun {
			known = known || s == p.Masked()
		}
		if !known {
			seenTun = append(seenTun, p.Masked())
		}
		seenMu.Unlock()
	}
	return out
}

// tunAddr4: the adapter's IPv4 address (invalid if none).
func tunAddr4() netip.Prefix {
	for _, p := range tunAddrs() {
		if p.Addr().Is4() {
			return p
		}
	}
	return netip.Prefix{}
}

// tunDNS: the TUN's DNS server, the on-link peer right after the adapter's address.
func tunDNS() string {
	if p := tunAddr4(); p.IsValid() {
		return p.Addr().Next().String()
	}
	return "172.19.0.2"
}

func inTunNet(local string) bool {
	ap, err := netip.ParseAddrPort(local)
	if err != nil {
		return false
	}
	tunAddrs()
	seenMu.Lock()
	defer seenMu.Unlock()
	for _, p := range seenTun {
		if p.Contains(ap.Addr().Unmap()) {
			return true
		}
	}
	return false
}
