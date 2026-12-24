//go:build windows

package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Runs the real xray.exe through LocalRunner (hidden window, job object, config on stdin).
// XRAY_WIN_DIR = folder with xray.exe.
func TestWindowsRunnerWithXray(t *testing.T) {
	dir := os.Getenv("XRAY_WIN_DIR")
	if dir == "" {
		t.Skip("XRAY_WIN_DIR not set")
	}
	x := &Xray{Dir: dir}
	if _, err := os.Stat(filepath.Join(dir, "xray.exe")); err != nil {
		t.Fatal(err)
	}
	v, err := x.Version(context.Background())
	if err != nil || !strings.HasPrefix(v, "26.") {
		t.Fatalf("version %q %v", v, err)
	}
	cfg := []byte(`{"inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}]}`)
	if err := x.Test(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := x.Test(context.Background(), []byte(`{"outbounds":[{"protocol":"nope"}]}`)); err == nil {
		t.Fatal("bad config accepted")
	}
	var lines []string
	inst, err := x.Runner().Start(context.Background(), cfg, func(l string) { lines = append(lines, l) })
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inst.Done():
		t.Fatalf("exited early: %v", inst.Err())
	case <-time.After(1500 * time.Millisecond):
	}
	if err := inst.Stop(); err != nil {
		t.Fatal(err)
	}
	<-inst.Done()
	if inst.Err() != nil {
		t.Fatalf("stop reported error: %v", inst.Err())
	}
	t.Logf("xray %s ran and stopped; %d log lines", v, len(lines))
}
