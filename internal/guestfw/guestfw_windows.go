// Package guestfw closes the network to the guests of Hyper-V, WSL and Windows Sandbox among them.
// The filters of the host never see their traffic, so Windows 11 22H2 keeps them a firewall of their own.
package guestfw

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrUnsupported is a Windows that keeps no firewall for its guests.
var ErrUnsupported = errors.New("this Windows keeps no firewall for its guests")

const ruleClass = "MSFT_NetFirewallHyperVRule"

// The values of the class. No creator named means every one of them.
const (
	directionInbound  = 1
	directionOutbound = 2
	actionBlock       = 4
	enabled           = 1
)

// rule is stored by Windows across restarts, so its fixed id is how a later run finds it.
type rule struct {
	id        string
	name      string
	direction int32
}

var rules = []rule{
	{"verqis-guests-out", "Verqis kill switch: guests to the network", directionOutbound},
	{"verqis-guests-in", "Verqis kill switch: network to the guests", directionInbound},
}

func (r rule) path() string {
	return fmt.Sprintf(`%s.CreationClassName="MSFT|FW|FirewallHyperVRule|%s",`+
		`PolicyRuleName="",SystemCreationClassName="",SystemName=""`, ruleClass, r.id)
}

// Close refuses every guest new connections either way. One open before goes on.
func Close() error {
	return withServices(func(services *wbemServices) error {
		class, err := services.class(ruleClass)
		if err != nil {
			return err
		}
		defer class.release()
		for _, rule := range rules {
			if err := put(services, class, rule); err != nil {
				return fmt.Errorf("%s: %w", rule.id, err)
			}
		}
		return nil
	})
}

func put(services *wbemServices, class *wbemObject, rule rule) error {
	instance, err := class.spawn()
	if err != nil {
		return err
	}
	defer instance.release()
	if err := errors.Join(
		instance.putString("InstanceID", rule.id),
		instance.putString("ElementName", rule.name),
		instance.putNumber("Direction", rule.direction),
		instance.putNumber("Action", actionBlock),
		instance.putNumber("Enabled", enabled),
	); err != nil {
		return err
	}
	if err := services.create(instance); err != nil && !exists(err) {
		return err
	}
	return nil
}

// Open takes both rules out, those an earlier run left included.
func Open() error {
	err := withServices(func(services *wbemServices) error {
		var failures []error
		for _, rule := range rules {
			if err := services.remove(rule.path()); err != nil && !missing(err) {
				failures = append(failures, fmt.Errorf("%s: %w", rule.id, err))
			}
		}
		return errors.Join(failures...)
	})
	if errors.Is(err, ErrUnsupported) {
		return nil
	}
	return err
}

const (
	wbemNotFound      = syscall.Errno(0x80041002)
	wbemInvalidClass  = syscall.Errno(0x80041010)
	wbemAlreadyExists = syscall.Errno(0x80041019)
	win32Exists       = syscall.Errno(0x800700B7)
)

func missing(err error) bool {
	return errors.Is(err, wbemNotFound) || errors.Is(err, wbemInvalidClass)
}

func exists(err error) bool {
	return errors.Is(err, wbemAlreadyExists) || errors.Is(err, win32Exists)
}

const (
	coinitMultithreaded = 0x0
	resultFalse         = syscall.Errno(0x00000001) // This thread was already in an apartment.
	resultChangedMode   = syscall.Errno(0x80010106)

	authenticationWinNT = 10
	levelCall           = 3
	levelImpersonate    = 3

	variantInt32  = 3 // VT_I4, which carries CIM_UINT16 as well
	variantString = 8 // VT_BSTR
)

var (
	classWbemLocator = windows.GUID{
		Data1: 0x4590F811,
		Data2: 0x1D3A,
		Data3: 0x11D0,
		Data4: [8]byte{0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24},
	}
	interfaceWbemLocator = windows.GUID{
		Data1: 0xDC12A687,
		Data2: 0x737F,
		Data3: 0x11CF,
		Data4: [8]byte{0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24},
	}

	ole32                 = windows.NewLazySystemDLL("ole32.dll")
	procCoCreateInstance  = ole32.NewProc("CoCreateInstance")
	procCoSetProxyBlanket = ole32.NewProc("CoSetProxyBlanket")
	oleaut32              = windows.NewLazySystemDLL("oleaut32.dll")
	procSysAllocString    = oleaut32.NewProc("SysAllocString")
	procSysFreeString     = oleaut32.NewProc("SysFreeString")
)

type wbemLocator struct {
	vtable *struct {
		queryInterface, addRef, release uintptr
		connectServer                   uintptr
	}
}

// wbemServices is IWbemServices, the slots before the last one called named so
// the offset can be checked against the Windows declaration.
type wbemServices struct {
	vtable *struct {
		queryInterface, addRef, release       uintptr
		openNamespace, cancelAsync, querySink uintptr
		getObject, getObjectAsync             uintptr
		putClass, putClassAsync               uintptr
		deleteClass, deleteClassAsync         uintptr
		createClassEnum, createClassEnumAsync uintptr
		putInstance, putInstanceAsync         uintptr
		deleteInstance                        uintptr
	}
}

type wbemObject struct {
	vtable *struct {
		queryInterface, addRef, release         uintptr
		getQualifierSet, get, put, delete       uintptr
		getNames, beginEnumeration, next        uintptr
		endEnumeration, getPropertyQualifierSet uintptr
		clone, getObjectText, spawnDerivedClass uintptr
		spawnInstance                           uintptr
	}
}

// variant is the 64-bit VARIANT layout.
type variant struct {
	vt    uint16
	_     [3]uint16
	value uintptr
	_     uintptr
}

func failed(result uintptr) error {
	if int32(result) >= 0 {
		return nil
	}
	return syscall.Errno(uint32(result))
}

func withServices(work func(*wbemServices) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	err := windows.CoInitializeEx(0, coinitMultithreaded)
	if err == nil || errors.Is(err, resultFalse) {
		defer windows.CoUninitialize()
	} else if !errors.Is(err, resultChangedMode) {
		return err
	}

	var locator *wbemLocator
	result, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&classWbemLocator)), 0, windows.CLSCTX_INPROC_SERVER,
		uintptr(unsafe.Pointer(&interfaceWbemLocator)), uintptr(unsafe.Pointer(&locator)),
	)
	if err := failed(result); err != nil {
		return fmt.Errorf("WMI did not answer: %w", err)
	}
	defer syscall.SyscallN(locator.vtable.release, uintptr(unsafe.Pointer(locator)))

	namespace := bstr(`ROOT\standardcimv2`)
	defer free(namespace)
	var services *wbemServices
	result, _, _ = syscall.SyscallN(locator.vtable.connectServer, uintptr(unsafe.Pointer(locator)),
		namespace, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&services)))
	if err := failed(result); err != nil {
		return fmt.Errorf("the namespace of the firewall did not open: %w", err)
	}
	defer syscall.SyscallN(services.vtable.release, uintptr(unsafe.Pointer(services)))
	result, _, _ = procCoSetProxyBlanket.Call(uintptr(unsafe.Pointer(services)),
		authenticationWinNT, 0, 0, levelCall, levelImpersonate, 0, 0)
	if err := failed(result); err != nil {
		return err
	}
	return work(services)
}

func (s *wbemServices) class(name string) (*wbemObject, error) {
	path := bstr(name)
	defer free(path)
	var class *wbemObject
	result, _, _ := syscall.SyscallN(s.vtable.getObject, uintptr(unsafe.Pointer(s)),
		path, 0, 0, uintptr(unsafe.Pointer(&class)), 0)
	if err := failed(result); missing(err) {
		return nil, ErrUnsupported
	} else if err != nil {
		return nil, err
	}
	return class, nil
}

func (s *wbemServices) create(instance *wbemObject) error {
	result, _, _ := syscall.SyscallN(s.vtable.putInstance, uintptr(unsafe.Pointer(s)),
		uintptr(unsafe.Pointer(instance)), 0, 0, 0)
	return failed(result)
}

func (s *wbemServices) remove(path string) error {
	object := bstr(path)
	defer free(object)
	result, _, _ := syscall.SyscallN(s.vtable.deleteInstance, uintptr(unsafe.Pointer(s)), object, 0, 0, 0)
	return failed(result)
}

func (o *wbemObject) release() {
	_, _, _ = syscall.SyscallN(o.vtable.release, uintptr(unsafe.Pointer(o)))
}

func (o *wbemObject) spawn() (*wbemObject, error) {
	var instance *wbemObject
	result, _, _ := syscall.SyscallN(o.vtable.spawnInstance, uintptr(unsafe.Pointer(o)),
		0, uintptr(unsafe.Pointer(&instance)))
	return instance, failed(result)
}

func (o *wbemObject) putString(property, value string) error {
	text := bstr(value)
	defer free(text)
	return o.set(property, variant{vt: variantString, value: text})
}

func (o *wbemObject) putNumber(property string, value int32) error {
	return o.set(property, variant{vt: variantInt32, value: uintptr(value)})
}

func (o *wbemObject) set(property string, value variant) error {
	name, err := windows.UTF16PtrFromString(property)
	if err != nil {
		return err
	}
	result, _, _ := syscall.SyscallN(o.vtable.put, uintptr(unsafe.Pointer(o)),
		uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&value)), 0)
	if err := failed(result); err != nil {
		return fmt.Errorf("%s: %w", property, err)
	}
	return nil
}

// bstr is owed a [free].
func bstr(text string) uintptr {
	wide, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return 0
	}
	allocated, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(wide)))
	return allocated
}

func free(text uintptr) { _, _, _ = procSysFreeString.Call(text) }
