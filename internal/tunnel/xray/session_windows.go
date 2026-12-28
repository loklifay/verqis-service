package xray

import (
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

// adapterGUID is fixed: a random wintun GUID per session would register a new
// unknown network every time.
var adapterGUID = windows.GUID{
	Data1: 0x2b6778f9,
	Data2: 0xb5f0,
	Data3: 0x49ad,
	Data4: [8]byte{0x9a, 0x70, 0x93, 0xea, 0xe5, 0x1b, 0xf8, 0x1a},
}

func prepareAdapter() { tun.WintunStaticRequestedGUID = &adapterGUID }
