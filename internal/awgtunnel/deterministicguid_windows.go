/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

package awgtunnel

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/sys/windows"
	"golang.org/x/text/unicode/norm"
)

const fixedGUIDLabel = "Fixed WireGuard Windows GUID v1 jason@zx2c4.com"

// adapterGUID hashes the tunnel's name alone: a GUID that moved with keys or
// AllowedIPs made every server a network Windows had never seen.
func adapterGUID(name string) *windows.GUID {
	b2, _ := blake2s.New256(nil)
	b2.Write([]byte(fixedGUIDLabel))
	normalized := norm.NFC.Bytes([]byte(name))
	var length [4]byte
	binary.LittleEndian.PutUint32(length[:], uint32(len(normalized)))
	b2.Write(length[:])
	b2.Write(normalized)
	return (*windows.GUID)(unsafe.Pointer(&b2.Sum(nil)[0]))
}
