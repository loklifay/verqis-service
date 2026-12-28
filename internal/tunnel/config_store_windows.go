package tunnel

import (
	"bytes"
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// seal is DPAPI in machine scope, which lets LocalSystem read the file
// unattended.
func seal(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("nothing to seal")
	}
	in := windows.DataBlob{Size: uint32(len(raw)), Data: &raw[0]}
	var out windows.DataBlob
	err := windows.CryptProtectData(
		&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE, &out,
	)
	if err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

func unseal(sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, fmt.Errorf("%w: nothing to unseal", errSealBroken)
	}
	in := windows.DataBlob{Size: uint32(len(sealed)), Data: &sealed[0]}
	var out windows.DataBlob
	err := windows.CryptUnprotectData(
		&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE, &out,
	)
	if faultsTheFile(err) {
		return nil, fmt.Errorf("%w: %w", errSealBroken, err)
	}
	if err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

// faultsTheFile is a refusal of what the file holds, which no later try
// changes: a torn blob, or one sealed under another machine's key.
func faultsTheFile(err error) bool {
	for _, code := range []syscall.Errno{
		windows.ERROR_INVALID_DATA,
		syscall.Errno(windows.NTE_BAD_DATA),
		syscall.Errno(windows.NTE_BAD_KEY_STATE),
	} {
		if errors.Is(err, code) {
			return true
		}
	}
	return false
}

// takeBlob copies what DPAPI allocated and frees the allocation.
func takeBlob(blob *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(blob.Data)))
	return bytes.Clone(unsafe.Slice(blob.Data, blob.Size))
}
