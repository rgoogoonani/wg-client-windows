//go:build windows

package store

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// DPAPIProtector encrypts data with the Windows Data Protection API under
// the account the service runs as (LocalSystem), so only processes running
// as SYSTEM on this machine can decrypt it.
type DPAPIProtector struct{}

// Kept from the first beta (WG Client) so its secrets still open.
var dpapiEntropy = []byte("wg-client profile v1")

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func takeBlob(out *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...)
}

func (DPAPIProtector) Protect(data []byte) ([]byte, error) {
	var out windows.DataBlob
	name, _ := windows.UTF16PtrFromString("wg-client")
	err := windows.CryptProtectData(blob(data), name, blob(dpapiEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	if err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

func (DPAPIProtector) Unprotect(data []byte) ([]byte, error) {
	var out windows.DataBlob
	err := windows.CryptUnprotectData(blob(data), nil, blob(dpapiEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	if err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}
