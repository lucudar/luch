//go:build windows && amd64

package elevate

import (
	"testing"
	"unsafe"
)

func TestShellExecuteInfoLayout(t *testing.T) {
	if n := unsafe.Sizeof(shellExecuteInfo{}); n != 112 {
		t.Fatalf("SHELLEXECUTEINFOW is %d bytes, want 112", n)
	}
	if o := unsafe.Offsetof(shellExecuteInfo{}.Process); o != 104 {
		t.Fatalf("hProcess at %d, want 104", o)
	}
}
