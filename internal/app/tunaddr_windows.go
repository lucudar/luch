package app

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// routeNets: every route of the system except those on our own adapter. A network that is
// only routed (a VPN of another program, a static route to a lab) is as much a conflict as
// an address: traffic to the TUN's DNS peer could leave the wrong way.
func routeNets(own string) []netip.Prefix {
	ownIdx := uint32(0)
	if ifc, err := net.InterfaceByName(own); err == nil {
		ownIdx = uint32(ifc.Index)
	}
	var out []netip.Prefix
	for _, fam := range []uint16{windows.AF_INET, windows.AF_INET6} {
		var t *windows.MibIpForwardTable2
		if err := windows.GetIpForwardTable2(fam, &t); err != nil || t == nil {
			continue
		}
		for _, r := range t.Rows() {
			if ownIdx != 0 && r.InterfaceIndex == ownIdx {
				continue
			}
			if p, ok := rawPrefix(&r.DestinationPrefix); ok {
				out = append(out, p)
			}
		}
		windows.FreeMibTable(unsafe.Pointer(t))
	}
	return out
}

func rawPrefix(p *windows.IpAddressPrefix) (netip.Prefix, bool) {
	b := (*[24]byte)(unsafe.Pointer(&p.Prefix.Data))
	switch p.Prefix.Family {
	case windows.AF_INET:
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(b[0:4])), int(p.PrefixLength)), true
	case windows.AF_INET6:
		return netip.PrefixFrom(netip.AddrFrom16([16]byte(b[4:20])), int(p.PrefixLength)), true
	}
	return netip.Prefix{}, false
}
