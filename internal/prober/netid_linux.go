//go:build linux

package prober

import (
	"bufio"
	"os"
	"strings"
)

// DefaultInterface is the interface of the default route, skipping exclude (our TUN).
func DefaultInterface(exclude string) string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) > 2 && fl[1] == "00000000" && fl[0] != exclude && fl[2] != "00000000" {
			return fl[0]
		}
	}
	return ""
}

// networkFingerprint: default route interface + gateway from /proc/net/route.
func networkFingerprint() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) > 2 && fl[1] == "00000000" && fl[2] != "00000000" {
			return fl[0] + "|" + fl[2]
		}
	}
	return ""
}
