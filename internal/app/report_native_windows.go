//go:build windows

package app

import (
	"context"
	"fmt"
	"math/bits"
	"net"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func reportDirectDial(iface string) (reportDial, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	if iface != "" {
		// bindIface is a Windows friendly name, not necessarily net.Interface.Name.
		var index4, index6 uint32
		size := uint32(32 << 10)
		for i := 0; i < 3; i++ {
			buf := make([]byte, size)
			err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
			if err == windows.ERROR_BUFFER_OVERFLOW {
				continue
			}
			if err != nil {
				return nil, err
			}
			for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
				if windows.UTF16PtrToString(a.FriendlyName) == iface {
					index4, index6 = a.IfIndex, a.Ipv6IfIndex
					break
				}
			}
			break
		}
		if index4 == 0 && index6 == 0 {
			return nil, fmt.Errorf("физический интерфейс не найден")
		}
		d.Control = func(network, _ string, c syscall.RawConn) error {
			var err error
			e := c.Control(func(fd uintptr) {
				if network == "tcp6" || network == "udp6" {
					if index6 == 0 {
						err = fmt.Errorf("нет физического IPv6 интерфейса")
						return
					}
					// IPV6_UNICAST_IF is 31 in the Windows SDK (not exported by x/sys).
					err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31, int(index6))
				} else {
					if index4 == 0 {
						err = fmt.Errorf("нет физического IPv4 интерфейса")
						return
					}
					// IP_UNICAST_IF is also 31; unlike IPv6 its index is network byte order.
					err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(bits.ReverseBytes32(index4)))
				}
			})
			if e != nil {
				return e
			}
			return err
		}
		// Go's resolver is used so the DNS socket also gets the physical binding.
		d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			r := &net.Dialer{Timeout: 2 * time.Second, Control: d.Control}
			return r.DialContext(ctx, network, "1.1.1.1:53")
		}}
	}
	return d.DialContext, nil
}
func revealReportFile(path string) error {
	cmd := exec.Command("explorer.exe", "/select,"+path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func reportKnownFolders() []string {
	var folders []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Desktop, windows.FOLDERID_Downloads} {
		if path, err := windows.KnownFolderPath(id, 0); err == nil && path != "" {
			folders = append(folders, path)
		}
	}
	return folders
}
