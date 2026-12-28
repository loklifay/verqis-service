package netid

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The WinRT reading of the SSID, for when the location consent of Windows 11
// 24H2 closes WLAN_INTF_OPCODE_CURRENT_CONNECTION, to SYSTEM as well.
var (
	modcombase = windows.NewLazySystemDLL("combase.dll")

	procRoInitialize              = modcombase.NewProc("RoInitialize")
	procRoUninitialize            = modcombase.NewProc("RoUninitialize")
	procRoGetActivationFactory    = modcombase.NewProc("RoGetActivationFactory")
	procWindowsCreateString       = modcombase.NewProc("WindowsCreateString")
	procWindowsDeleteString       = modcombase.NewProc("WindowsDeleteString")
	procWindowsGetStringRawBuffer = modcombase.NewProc("WindowsGetStringRawBuffer")

	errProfilesUnavailable = errors.New("the connection profiles did not answer")
)

const (
	roInitMultithreaded = 1

	resultFalse       = 0x00000001 // This thread was already in an apartment.
	resultChangedMode = 0x80010106 // RPC_E_CHANGED_MODE: an apartment of the other model.

	networkInformationClass = "Windows.Networking.Connectivity.NetworkInformation"
)

// The IIDs as windows.networking.connectivity.h of SDK 10.0.26100 declares them.
var (
	interfaceNetworkInformationStatics = windows.GUID{
		Data1: 0x5074f851, Data2: 0x950d, Data3: 0x4165,
		Data4: [8]byte{0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea},
	}
	interfaceConnectionProfile2 = windows.GUID{
		Data1: 0xe2045145, Data2: 0x4c9f, Data3: 0x400c,
		Data4: [8]byte{0x91, 0x50, 0x7e, 0xc7, 0xd6, 0xe2, 0x88, 0x8a},
	}
)

// inspectable is the IInspectable head every interface below starts with.
type inspectable struct {
	queryInterface      uintptr
	addRef              uintptr
	release             uintptr
	getIids             uintptr
	getRuntimeClassName uintptr
	getTrustLevel       uintptr
}

// The slots before the ones called are named so the offsets can be checked
// against the Windows declarations.
type networkInformationStatics struct {
	vtable *networkInformationStaticsVtbl
}

type networkInformationStaticsVtbl struct {
	inspectable
	getConnectionProfiles uintptr
}

// profileView is IVectorView<ConnectionProfile>.
type profileView struct {
	vtable *profileViewVtbl
}

type profileViewVtbl struct {
	inspectable
	getAt   uintptr
	getSize uintptr
}

type connectionProfile struct {
	vtable *connectionProfileVtbl
}

type connectionProfileVtbl struct {
	inspectable
	getProfileName              uintptr
	getNetworkConnectivityLevel uintptr
	getNetworkNames             uintptr
	getConnectionCost           uintptr
	getDataPlanStatus           uintptr
	getNetworkAdapter           uintptr
}

type connectionProfile2 struct {
	vtable *connectionProfile2Vtbl
}

type connectionProfile2Vtbl struct {
	inspectable
	getIsWwanConnectionProfile      uintptr
	getIsWlanConnectionProfile      uintptr
	getWwanConnectionProfileDetails uintptr
	getWlanConnectionProfileDetails uintptr
}

type networkAdapter struct {
	vtable *networkAdapterVtbl
}

type networkAdapterVtbl struct {
	inspectable
	getOutboundMaxBitsPerSecond uintptr
	getInboundMaxBitsPerSecond  uintptr
	getIanaInterfaceType        uintptr
	getNetworkItem              uintptr
	getNetworkAdapterID         uintptr
}

type wlanConnectionProfileDetails struct {
	vtable *wlanConnectionProfileDetailsVtbl
}

type wlanConnectionProfileDetailsVtbl struct {
	inspectable
	getConnectedSsid uintptr
}

// connectedSSID is the SSID WinRT names for the adapter with this GUID, or "".
func connectedSSID(guid windows.GUID) string {
	var name string
	if err := eachWlanProfile(func(adapter windows.GUID, ssid string) {
		if adapter == guid && name == "" {
			name = ssid
		}
	}); err != nil {
		return ""
	}
	return name
}

// eachWlanProfile hands every WLAN connection profile to [visit], kept apart so
// tests can check the hand-counted vtables against the machine.
func eachWlanProfile(visit func(adapter windows.GUID, ssid string)) error {
	if err := modcombase.Load(); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	entered, err := enterRuntime()
	if err != nil {
		return err
	}
	if entered {
		defer procRoUninitialize.Call()
	}

	className, err := newHString(networkInformationClass)
	if err != nil {
		return err
	}
	defer procWindowsDeleteString.Call(className)

	var statics *networkInformationStatics
	result, _, _ := procRoGetActivationFactory.Call(
		className,
		uintptr(unsafe.Pointer(&interfaceNetworkInformationStatics)),
		uintptr(unsafe.Pointer(&statics)),
	)
	if int32(result) < 0 || statics == nil {
		return errProfilesUnavailable
	}
	defer syscall.SyscallN(statics.vtable.release, uintptr(unsafe.Pointer(statics)))

	var view *profileView
	result, _, _ = syscall.SyscallN(
		statics.vtable.getConnectionProfiles,
		uintptr(unsafe.Pointer(statics)),
		uintptr(unsafe.Pointer(&view)),
	)
	if int32(result) < 0 || view == nil {
		return errProfilesUnavailable
	}
	defer syscall.SyscallN(view.vtable.release, uintptr(unsafe.Pointer(view)))

	var count uint32
	result, _, _ = syscall.SyscallN(
		view.vtable.getSize,
		uintptr(unsafe.Pointer(view)),
		uintptr(unsafe.Pointer(&count)),
	)
	if int32(result) < 0 {
		return errProfilesUnavailable
	}
	for index := range count {
		var profile *connectionProfile
		result, _, _ = syscall.SyscallN(
			view.vtable.getAt,
			uintptr(unsafe.Pointer(view)),
			uintptr(index),
			uintptr(unsafe.Pointer(&profile)),
		)
		if int32(result) < 0 || profile == nil {
			continue
		}
		adapter, ssid, ok := profile.wlan()
		syscall.SyscallN(profile.vtable.release, uintptr(unsafe.Pointer(profile)))
		if ok {
			visit(adapter, ssid)
		}
	}
	return nil
}

// wlan answers the adapter and SSID of a WLAN profile, ok is false for any other.
func (p *connectionProfile) wlan() (adapter windows.GUID, ssid string, ok bool) {
	var second *connectionProfile2
	result, _, _ := syscall.SyscallN(
		p.vtable.queryInterface,
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&interfaceConnectionProfile2)),
		uintptr(unsafe.Pointer(&second)),
	)
	if int32(result) < 0 || second == nil {
		return adapter, "", false
	}
	defer syscall.SyscallN(second.vtable.release, uintptr(unsafe.Pointer(second)))

	var isWlan uint8
	result, _, _ = syscall.SyscallN(
		second.vtable.getIsWlanConnectionProfile,
		uintptr(unsafe.Pointer(second)),
		uintptr(unsafe.Pointer(&isWlan)),
	)
	if int32(result) < 0 || isWlan == 0 {
		return adapter, "", false
	}

	var network *networkAdapter
	result, _, _ = syscall.SyscallN(
		p.vtable.getNetworkAdapter,
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&network)),
	)
	if int32(result) < 0 || network == nil {
		return adapter, "", false
	}
	result, _, _ = syscall.SyscallN(
		network.vtable.getNetworkAdapterID,
		uintptr(unsafe.Pointer(network)),
		uintptr(unsafe.Pointer(&adapter)),
	)
	syscall.SyscallN(network.vtable.release, uintptr(unsafe.Pointer(network)))
	if int32(result) < 0 {
		return adapter, "", false
	}

	var details *wlanConnectionProfileDetails
	result, _, _ = syscall.SyscallN(
		second.vtable.getWlanConnectionProfileDetails,
		uintptr(unsafe.Pointer(second)),
		uintptr(unsafe.Pointer(&details)),
	)
	if int32(result) < 0 || details == nil {
		return adapter, "", true
	}
	defer syscall.SyscallN(details.vtable.release, uintptr(unsafe.Pointer(details)))

	var name uintptr
	result, _, _ = syscall.SyscallN(
		details.vtable.getConnectedSsid,
		uintptr(unsafe.Pointer(details)),
		uintptr(unsafe.Pointer(&name)),
	)
	if int32(result) < 0 {
		return adapter, "", true
	}
	defer procWindowsDeleteString.Call(name)
	return adapter, hStringText(name), true
}

// enterRuntime answers whether RoUninitialize is owed. A thread already in
// another apartment model is used as it is.
func enterRuntime() (bool, error) {
	result, _, _ := procRoInitialize.Call(roInitMultithreaded)
	switch uint32(result) {
	case 0, resultFalse:
		return true, nil
	case resultChangedMode:
		return false, nil
	default:
		return false, syscall.Errno(result)
	}
}

func newHString(text string) (uintptr, error) {
	characters, err := windows.UTF16FromString(text)
	if err != nil {
		return 0, err
	}
	var handle uintptr
	result, _, _ := procWindowsCreateString.Call(
		uintptr(unsafe.Pointer(&characters[0])),
		uintptr(len(characters)-1),
		uintptr(unsafe.Pointer(&handle)),
	)
	if int32(result) < 0 {
		return 0, syscall.Errno(result)
	}
	return handle, nil
}

// hStringText reads an HSTRING. A null one is the empty string.
func hStringText(handle uintptr) string {
	if handle == 0 {
		return ""
	}
	var length uint32
	buffer, _, _ := procWindowsGetStringRawBuffer.Call(handle, uintptr(unsafe.Pointer(&length)))
	if buffer == 0 || length == 0 {
		return ""
	}
	// The buffer belongs to the HSTRING, outside the Go heap.
	characters := *(**uint16)(unsafe.Pointer(&buffer))
	return windows.UTF16ToString(unsafe.Slice(characters, length))
}
