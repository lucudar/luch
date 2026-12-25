//go:build !windows && !linux

package app

import (
	"fmt"
	"net"
	"time"
)

func reportDirectDial(iface string) (reportDial, error) {
	if iface != "" {
		return nil, fmt.Errorf("привязка физического интерфейса не поддерживается")
	}
	return (&net.Dialer{Timeout: 3 * time.Second}).DialContext, nil
}
func revealReportFile(string) error { return nil }
func reportKnownFolders() []string  { return nil }
