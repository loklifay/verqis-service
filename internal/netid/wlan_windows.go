package netid

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// wlanapi.dll answered any process until the location consent of 24H2.
var (
	modwlanapi = windows.NewLazySystemDLL("wlanapi.dll")

	procWlanOpenHandle     = modwlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle    = modwlanapi.NewProc("WlanCloseHandle")
	procWlanEnumInterfaces = modwlanapi.NewProc("WlanEnumInterfaces")
	procWlanQueryInterface = modwlanapi.NewProc("WlanQueryInterface")
	procWlanFreeMemory     = modwlanapi.NewProc("WlanFreeMemory")
)

const (
	// Version 2, which the connection attributes below are shaped for.
	wlanClientVersion = 2

	// WLAN_INTF_OPCODE_CURRENT_CONNECTION.
	wlanOpcodeCurrentConnection = 7

	// wlan_interface_state_connected.
	wlanInterfaceConnected = 1

	// DOT11_SSID_MAX_LENGTH.
	dot11SSIDMaxLength = 32
)

type dot11SSID struct {
	Length uint32
	SSID   [dot11SSIDMaxLength]uint8
}

type wlanAssociationAttributes struct {
	SSID          dot11SSID
	BSSType       uint32
	BSSID         [6]uint8
	PHYType       uint32
	PHYIndex      uint32
	SignalQuality uint32
	ReceiveRate   uint32
	TransmitRate  uint32
}

type wlanSecurityAttributes struct {
	SecurityEnabled int32
	OneXEnabled     int32
	AuthAlgorithm   uint32
	CipherAlgorithm uint32
}

type wlanConnectionAttributes struct {
	State       uint32
	Mode        uint32
	ProfileName [256]uint16
	Association wlanAssociationAttributes
	Security    wlanSecurityAttributes
}

type wlanInterfaceInfo struct {
	GUID        windows.GUID
	Description [256]uint16
	State       uint32
}

type wlanInterfaceInfoList struct {
	Count uint32
	Index uint32
	Items [1]wlanInterfaceInfo
}

// ssidOf is the SSID of the connected interface with this GUID, or "" on any
// failure: the name is only a caption.
func ssidOf(guid windows.GUID) string {
	if err := modwlanapi.Load(); err != nil {
		return ""
	}

	var handle windows.Handle
	var negotiated uint32
	if status, _, _ := procWlanOpenHandle.Call(
		uintptr(wlanClientVersion),
		0,
		uintptr(unsafe.Pointer(&negotiated)),
		uintptr(unsafe.Pointer(&handle)),
	); status != uintptr(windows.ERROR_SUCCESS) {
		return ""
	}
	defer procWlanCloseHandle.Call(uintptr(handle), 0)

	var list *wlanInterfaceInfoList
	if status, _, _ := procWlanEnumInterfaces.Call(
		uintptr(handle),
		0,
		uintptr(unsafe.Pointer(&list)),
	); status != uintptr(windows.ERROR_SUCCESS) {
		return ""
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(list)))

	for _, adapter := range wlanInterfaces(list) {
		if adapter.GUID != guid || adapter.State != wlanInterfaceConnected {
			continue
		}
		if name := currentSSID(handle, adapter.GUID); name != "" {
			return name
		}
		return connectedSSID(guid)
	}
	return ""
}

func currentSSID(handle windows.Handle, guid windows.GUID) string {
	var size uint32
	var attributes *wlanConnectionAttributes
	if status, _, _ := procWlanQueryInterface.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&guid)),
		uintptr(wlanOpcodeCurrentConnection),
		0,
		uintptr(unsafe.Pointer(&size)),
		uintptr(unsafe.Pointer(&attributes)),
		0,
	); status != uintptr(windows.ERROR_SUCCESS) {
		return ""
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(attributes)))

	// A structure shorter than this build's would be read past its end.
	if size < uint32(unsafe.Sizeof(*attributes)) {
		return ""
	}
	return ssidText(attributes.Association.SSID)
}

// wlanInterfaces spells out the list's trailing array of one, which the API
// overruns.
func wlanInterfaces(list *wlanInterfaceInfoList) []wlanInterfaceInfo {
	if list == nil || list.Count == 0 {
		return nil
	}
	return unsafe.Slice(&list.Items[0], list.Count)
}

func ssidText(ssid dot11SSID) string {
	if ssid.Length > dot11SSIDMaxLength {
		return ""
	}
	return ssidName(ssid.SSID[:ssid.Length])
}
