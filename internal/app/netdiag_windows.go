//go:build windows

package app

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// netDiag describes adapters, default routes and DNS for diagnostics. MAC addresses and
// host names are left out; public addresses are hidden by the Redactor afterwards.
func netDiag() string {
	var b strings.Builder
	size := uint32(32 << 10)
	var buf []byte
	var err error
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		err = windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err != windows.ERROR_BUFFER_OVERFLOW {
			break
		}
	}
	if err != nil {
		fmt.Fprintf(&b, "  адаптеры: %v\n", err)
	} else {
		for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
			if a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
				continue
			}
			status := map[uint32]string{1: "up", 2: "down"}[a.OperStatus]
			if status == "" {
				status = fmt.Sprint(a.OperStatus)
			}
			fmt.Fprintf(&b, "  %q (%s) %s тип=%d метрика4=%d метрика6=%d\n", windows.UTF16PtrToString(a.FriendlyName), windows.UTF16PtrToString(a.Description), status, a.IfType, a.Ipv4Metric, a.Ipv6Metric)
			var ips, gws, dns []string
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				ips = append(ips, u.Address.IP().String())
			}
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				gws = append(gws, g.Address.IP().String())
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				dns = append(dns, d.Address.IP().String())
			}
			fmt.Fprintf(&b, "    адреса: %s; шлюзы: %s; DNS: %s\n", strings.Join(ips, " "), strings.Join(gws, " "), strings.Join(dns, " "))
		}
	}
	// Route tables only (route print also lists MAC addresses in its interface list).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "route", "print")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintf(&b, "  route print: %v\n", err)
		return b.String()
	}
	lines := strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n")
	keep := false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "IPv4 ") || strings.HasPrefix(t, "IPv6 ") {
			keep = true
		}
		if keep && t != "" && !strings.HasPrefix(t, "====") {
			f := strings.Fields(t)
			// Default and TUN routes are what matters; skip the long per-host tail.
			if strings.Contains(t, "0.0.0.0          0.0.0.0") || strings.HasPrefix(t, "IPv") || strings.Contains(t, "::/0") || tunRoute(f) || (len(f) > 0 && strings.HasSuffix(f[0], ":")) {
				b.WriteString("  " + t + "\n")
			}
		}
	}
	return b.String()
}

// tunRoute: a route print line for one of the TUN's possible subnets.
func tunRoute(f []string) bool {
	if len(f) == 0 {
		return false
	}
	dst := f[0]
	if i := strings.IndexByte(dst, '/'); i > 0 {
		dst = dst[:i]
	}
	a, err := netip.ParseAddr(dst)
	if err != nil {
		return false
	}
	for _, p := range append(append([]netip.Prefix{}, TunCandidates4...), TunCandidates6...) {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
