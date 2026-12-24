//go:build windows

package prober

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultInterface is the friendly name (what Xray's sockopt.interface expects) of the
// first up adapter with a default gateway, skipping exclude (our TUN).
func DefaultInterface(exclude string) string {
	// The adapter Windows sends default traffic through: up, with a gateway, lowest IPv4
	// metric (Hyper-V and VPN adapters with gateways come later), never our TUN.
	var name string
	best := ^uint32(0)
	walkAdapters(func(a *windows.IpAdapterAddresses) bool {
		n := windows.UTF16PtrToString(a.FriendlyName)
		if a.OperStatus != windows.IfOperStatusUp || a.FirstGatewayAddress == nil || n == exclude || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			return true
		}
		if m := a.Ipv4Metric; name == "" || m < best {
			name, best = n, m
		}
		return true
	})
	return name
}

func walkAdapters(f func(a *windows.IpAdapterAddresses) bool) {
	var size uint32 = 16 << 10
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, aa, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return
		}
		for a := aa; a != nil; a = a.Next {
			if !f(a) {
				return
			}
		}
		return
	}
}

// networkFingerprint: the first up adapter with a default gateway: its gateway address,
// DNS suffix and the adapter's MAC. Our own TUN adapter has no gateway and is skipped.
func networkFingerprint() string {
	var size uint32 = 16 << 10
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, aa, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return ""
		}
		for a := aa; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp || a.FirstGatewayAddress == nil {
				continue
			}
			gw := a.FirstGatewayAddress.Address.IP()
			mac := net.HardwareAddr(a.PhysicalAddress[:a.PhysicalAddressLength])
			return fmt.Sprintf("%s|%s|%s", gw, windows.UTF16PtrToString(a.DnsSuffix), mac)
		}
		return ""
	}
	return ""
}
