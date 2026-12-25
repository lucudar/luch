// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Luch test for ResetLocalIPCache. Needs root on Linux (adds a dummy interface).

package net

import (
	"net"
	"os"
	"os/exec"
	"runtime"
	"testing"
)

func TestLuchResetLocalIPCache(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("no ip command")
	}
	ip := net.ParseIP("10.213.77.1")
	exec.Command("ip", "link", "del", "luchtest0").Run()
	if out, err := exec.Command("ip", "link", "add", "luchtest0", "type", "dummy").CombinedOutput(); err != nil {
		t.Skipf("cannot add a dummy interface: %v %s", err, out)
	}
	defer exec.Command("ip", "link", "del", "luchtest0").Run()
	if local, _ := IsLocal(ip); local {
		t.Fatal("address local before it was added")
	}
	if out, err := exec.Command("ip", "addr", "add", "10.213.77.1/32", "dev", "luchtest0").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	// The stale list (the upstream behaviour this works around): the new address is not
	// seen for up to a minute.
	if local, _ := IsLocal(ip); local {
		t.Log("cache already refreshed (it was older than a minute)")
	}
	ResetLocalIPCache()
	if local, err := IsLocal(ip); !local || err != nil {
		t.Fatalf("after ResetLocalIPCache the new address is not local: %v %v", local, err)
	}
}
