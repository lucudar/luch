//go:build windows

package store

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultProtector on Windows is DPAPI bound to the current user: another Windows account,
// or a copy of the file on another PC, cannot decrypt it.
func DefaultProtector() Protector { return dpapi{} }

type dpapi struct{}

func (dpapi) Name() string { return "DPAPI" }

var entropy = []byte("luch-state-v1")

func (dpapi) Protect(b []byte) ([]byte, error) {
	return cryptProtect(b, true)
}

func (dpapi) Unprotect(b []byte) ([]byte, error) {
	return cryptProtect(b, false)
}

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func cryptProtect(b []byte, protect bool) ([]byte, error) {
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(blob(b), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(blob(b), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	res := make([]byte, out.Size)
	copy(res, unsafe.Slice(out.Data, out.Size))
	return res, nil
}
