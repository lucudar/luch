//go:build linux

package app

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func reportDirectDial(iface string) (reportDial, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	if iface != "" {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var err error
			e := c.Control(func(fd uintptr) { err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface) })
			if e != nil {
				return e
			}
			return err
		}
		// Resolve outside the TUN as well, through the same bound socket control.
		d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			r := &net.Dialer{Timeout: 2 * time.Second, Control: d.Control}
			return r.DialContext(ctx, network, "1.1.1.1:53")
		}}
	}
	return d.DialContext, nil
}
func revealReportFile(string) error { return nil }
func reportKnownFolders() []string  { return nil }
