// Package wfp wraps the Windows Filtering Platform for three lifetimes: split
// tunnel sublayers that outlive the process, a DNS guard that dies with the
// service, and a strict kill switch that survives BFE restarts and boots.
package wfp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The layers outgoing connections are decided on, named as in fwpmu.h.
var (
	LayerAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1,
		Data2: 0x05a7,
		Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	LayerAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b,
		Data2: 0x319f,
		Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}

	// The inbound layers: an outbound filter says nothing of connections opened to
	// this machine.
	LayerAuthRecvAcceptV4 = windows.GUID{
		Data1: 0xe1cd9fe7,
		Data2: 0xf4b5,
		Data3: 0x4273,
		Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50},
	}
	LayerAuthRecvAcceptV6 = windows.GUID{
		Data1: 0xa3b42c97,
		Data2: 0x9f04,
		Data3: 0x4672,
		Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f},
	}
)

var (
	conditionRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a,
		Data2: 0x1d64,
		Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	conditionProtocol = windows.GUID{
		Data1: 0x3971ef2b,
		Data2: 0x623e,
		Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	conditionRemotePort = windows.GUID{
		Data1: 0xc35a604d,
		Data2: 0xd22b,
		Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	conditionApplicationID = windows.GUID{
		Data1: 0xd78e1e87,
		Data2: 0x8644,
		Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	conditionFlags = windows.GUID{
		Data1: 0x632ce23b,
		Data2: 0x5167,
		Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}
	conditionLocalInterface = windows.GUID{
		Data1: 0x4cd62a49,
		Data2: 0x59c3,
		Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	conditionCompartmentID = windows.GUID{
		Data1: 0x35a791ab,
		Data2: 0x04ac,
		Data3: 0x4ff2,
		Data4: [8]byte{0xa6, 0xbb, 0xda, 0x6c, 0xfa, 0xc7, 0x18, 0x06},
	}
	conditionLocalPort = windows.GUID{
		Data1: 0x0c1ba1af,
		Data2: 0x5765,
		Data3: 0x453f,
		Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b},
	}
	conditionLocalAddress = windows.GUID{
		Data1: 0xd9ee00de,
		Data2: 0xc1ef,
		Data3: 0x4617,
		Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57},
	}
)

const (
	rpcAuthnWinNT = 10

	sessionFlagDynamic = 0x00000001

	// A boot-time filter cannot also be persistent, so covering a boot takes two sets.
	filterFlagPersistent   = 0x00000001
	filterFlagBootTime     = 0x00000002
	sublayerFlagPersistent = 0x00000001
	providerFlagPersistent = 0x00000001

	// Boot-time filters are listed only with the first flag, BFE-disabled ones with the second.
	enumFlagBootTimeOnly    = 0x00000004
	enumFlagIncludeDisabled = 0x00000010

	// FWP_ACTION_* values carry several bits each, so none works as a mask.
	actionAny = 0xffffffff

	enumPage = 64

	matchEqual        = 0
	matchGreater      = 1
	matchRange        = 5
	matchFlagsAllSet  = 6
	flagIsLoopback    = 0x00000001
	actionBlock       = 0x00000001 | 0x00001000 // terminating
	actionPermit      = 0x00000002 | 0x00001000 // terminating
	typeUint8         = 1
	typeUint16        = 2
	typeUint32        = 3
	typeUint64        = 4
	typeByteArray16   = 11
	typeByteBlob      = 12
	typeV4AddrMask    = 0x100
	typeV6AddrMask    = 0x101
	typeRange         = 0x102
	errFilterAbsent   = 0x80320003
	errProviderAbsent = 0x80320005
	errSublayerAbsent = 0x80320007
	errAlreadyExists  = 0x80320009

	// FWP_E_WRONG_SESSION: a sublayer of another dynamic session cannot be referenced.
	errWrongSession = 0x8032000c

	// DEFAULT_COMPARTMENT_ID of ntdef.h, the host's own stack. Zero is unspecified.
	defaultCompartment = 1
)

var (
	modfwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procEngineOpen        = modfwpuclnt.NewProc("FwpmEngineOpen0")
	procEngineClose       = modfwpuclnt.NewProc("FwpmEngineClose0")
	procSubLayerAdd       = modfwpuclnt.NewProc("FwpmSubLayerAdd0")
	procSubLayerGetByKey  = modfwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procSubLayerDelete    = modfwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procProviderAdd       = modfwpuclnt.NewProc("FwpmProviderAdd0")
	procProviderDelete    = modfwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFilterAdd         = modfwpuclnt.NewProc("FwpmFilterAdd0")
	procFilterDeleteByKey = modfwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFilterEnumBegin   = modfwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFilterEnum        = modfwpuclnt.NewProc("FwpmFilterEnum0")
	procFilterEnumEnd     = modfwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFreeMemory        = modfwpuclnt.NewProc("FwpmFreeMemory0")
	procTransactionBegin  = modfwpuclnt.NewProc("FwpmTransactionBegin0")
	procTransactionCommit = modfwpuclnt.NewProc("FwpmTransactionCommit0")
	procTransactionAbort  = modfwpuclnt.NewProc("FwpmTransactionAbort0")
	procAppIDFromFileName = modfwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
)

// Structures crossing the boundary. The test checks sizes and offsets, since a
// padding mistake is silent.
type (
	displayData0 struct {
		name        *uint16
		description *uint16
	}

	v4AddrAndMask struct {
		addr uint32
		mask uint32
	}

	v6AddrAndMask struct {
		addr         [16]byte
		prefixLength uint8
	}

	byteBlob struct {
		size uint32
		data *uint8
	}

	// FWP_VALUE0 and FWP_CONDITION_VALUE0: a tag, then a union at a pointer boundary.
	value0 struct {
		kind uint32
		_    uint32
		data uintptr
	}

	// FWP_RANGE0: both ends of a span, each its own value.
	range0 struct {
		low  value0
		high value0
	}

	action0 struct {
		kind       uint32
		filterType windows.GUID
	}

	filterCondition0 struct {
		fieldKey  windows.GUID
		matchType uint32
		_         uint32
		value     value0
	}

	sublayer0 struct {
		subLayerKey  windows.GUID
		displayData  displayData0
		flags        uint32
		_            uint32
		providerKey  *windows.GUID
		providerData byteBlob
		weight       uint16
		_            [6]byte
	}

	provider0 struct {
		providerKey  windows.GUID
		displayData  displayData0
		flags        uint32
		_            uint32
		providerData byteBlob
		serviceName  *uint16
	}

	filterEnumTemplate0 struct {
		providerKey             *windows.GUID
		layerKey                windows.GUID
		enumType                uint32
		flags                   uint32
		providerContextTemplate uintptr
		numFilterConditions     uint32
		_                       uint32
		filterCondition         *filterCondition0
		actionMask              uint32
		_                       uint32
		calloutKey              *windows.GUID
	}

	session0 struct {
		sessionKey           windows.GUID
		displayData          displayData0
		flags                uint32
		txnWaitTimeoutInMSec uint32
		processID            uint32
		_                    uint32
		sid                  *windows.SID
		username             *uint16
		kernelMode           uint8
		_                    [7]byte
	}

	filter0 struct {
		filterKey           windows.GUID
		displayData         displayData0
		flags               uint32
		_                   uint32
		providerKey         *windows.GUID
		providerData        byteBlob
		layerKey            windows.GUID
		subLayerKey         windows.GUID
		weight              value0
		numFilterConditions uint32
		_                   uint32
		filterCondition     *filterCondition0
		action              action0
		// The rawContext union starts at the next pointer boundary.
		_                  [4]byte
		providerContextKey windows.GUID
		reserved           *windows.GUID
		filterID           uint64
		effectiveWeight    value0
	}
)

type Engine struct {
	handle uintptr
}

// ErrWrongSession is a filter naming an object another session owns. The kill
// switch then writes its set into a sublayer of its own.
var ErrWrongSession = windows.Errno(errWrongSession)

// transactionWait bounds the wait for another session's transaction in milliseconds.
// The refusal is FWP_E_TIMEOUT, which the caller retries.
const transactionWait = 60_000

// Open connects to the filtering engine. With [dynamic], everything added
// through the handle goes when the process does.
func Open(name, description string, dynamic bool) (*Engine, error) {
	if err := modfwpuclnt.Load(); err != nil {
		return nil, fmt.Errorf("fwpuclnt.dll: %w", err)
	}

	display, err := newDisplayData(name, description)
	if err != nil {
		return nil, err
	}
	session := session0{
		displayData:          *display,
		txnWaitTimeoutInMSec: transactionWait,
	}
	if dynamic {
		session.flags = sessionFlagDynamic
	}

	var handle uintptr
	code := call(procEngineOpen, 0, rpcAuthnWinNT, 0,
		uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&handle)))
	runtime.KeepAlive(display)
	if code != 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0: %w", windows.Errno(code))
	}
	return &Engine{handle: handle}, nil
}

// Close lets go of the handle. A dynamic session takes its objects with it.
func (e *Engine) Close() {
	if e == nil || e.handle == 0 {
		return
	}
	call(procEngineClose, e.handle)
	e.handle = 0
}

// InTransaction installs everything [change] adds or none of it.
func (e *Engine) InTransaction(change func() error) error {
	if code := call(procTransactionBegin, e.handle, 0); code != 0 {
		return fmt.Errorf("FwpmTransactionBegin0: %w", windows.Errno(code))
	}
	if err := change(); err != nil {
		call(procTransactionAbort, e.handle)
		return err
	}
	if code := call(procTransactionCommit, e.handle); code != 0 {
		call(procTransactionAbort, e.handle)
		return fmt.Errorf("FwpmTransactionCommit0: %w", windows.Errno(code))
	}
	return nil
}

// Provider owns a set of objects. BFE ties its persistent objects to its service.
type Provider struct {
	Key         windows.GUID
	Name        string
	Description string

	// ServiceName is the service whose start type BFE checks: persistent objects
	// are disabled unless it starts automatically, so disabling it releases a stuck
	// machine.
	ServiceName string

	Persistent bool
}

// AddProvider registers one. An existing provider is left as it is.
func (e *Engine) AddProvider(wanted Provider) error {
	display, err := newDisplayData(wanted.Name, wanted.Description)
	if err != nil {
		return err
	}
	provider := provider0{
		providerKey: wanted.Key,
		displayData: *display,
	}
	if wanted.Persistent {
		provider.flags = providerFlagPersistent
	}
	if wanted.ServiceName != "" {
		service, err := windows.UTF16PtrFromString(wanted.ServiceName)
		if err != nil {
			return err
		}
		provider.serviceName = service
	}

	code := call(procProviderAdd, e.handle, uintptr(unsafe.Pointer(&provider)), 0)
	runtime.KeepAlive(display)
	runtime.KeepAlive(provider.serviceName)
	if code != 0 && code != errAlreadyExists {
		return fmt.Errorf("FwpmProviderAdd0 %s: %w", wanted.Name, windows.Errno(code))
	}
	return nil
}

// DeleteProvider refuses while anything references the provider, so it comes last.
func (e *Engine) DeleteProvider(key windows.GUID) error {
	code := call(procProviderDelete, e.handle, uintptr(unsafe.Pointer(&key)))
	if code != 0 && code != errProviderAbsent {
		return fmt.Errorf("FwpmProviderDeleteByKey0: %w", windows.Errno(code))
	}
	return nil
}

// Sublayer is one arbitration group. Inside it the highest weight that matches
// decides, and between two of them a block always beats a permit.
type Sublayer struct {
	Key         windows.GUID
	Name        string
	Description string

	// Provider must be the same for a persistent sublayer and its filters.
	Provider *windows.GUID

	Persistent bool
}

// ErrNotPersistent is a sublayer wanted persistent that exists without the flag
// and cannot be recreated, as filters stand in it.
var ErrNotPersistent = errors.New("the sublayer exists and is not persistent")

// EnsureSublayer creates the sublayer unless it exists, which another client of the
// driver may have done, and reports whether it did. One wanted persistent and
// found without the flag is recreated, which WFP allows only while it is empty.
func (e *Engine) EnsureSublayer(wanted Sublayer) (bool, error) {
	exists, persistent, err := e.sublayerFlags(wanted.Key)
	if err != nil {
		return false, fmt.Errorf("%s: %w", wanted.Name, err)
	}
	if exists && (persistent || !wanted.Persistent) {
		return false, nil
	}

	err = e.InTransaction(func() error {
		if exists {
			if err := e.DeleteSublayer(wanted.Key); err != nil {
				return err
			}
		}
		return e.AddSublayer(wanted)
	})
	if err != nil && exists {
		return false, fmt.Errorf("%w: %s: %v", ErrNotPersistent, wanted.Name, err)
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// SublayerPersistent answers whether the sublayer exists with the flag a
// persistent filter needs.
func (e *Engine) SublayerPersistent(key windows.GUID) (bool, error) {
	exists, persistent, err := e.sublayerFlags(key)
	return exists && persistent, err
}

func (e *Engine) sublayerFlags(key windows.GUID) (exists, persistent bool, err error) {
	var existing *sublayer0
	code := call(procSubLayerGetByKey, e.handle,
		uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&existing)))
	switch code {
	case 0:
		persistent = existing.flags&sublayerFlagPersistent != 0
		call(procFreeMemory, uintptr(unsafe.Pointer(&existing)))
		return true, persistent, nil
	case errSublayerAbsent:
		return false, false, nil
	default:
		return false, false, fmt.Errorf("FwpmSubLayerGetByKey0: %w", windows.Errno(code))
	}
}

// AddSublayer creates one without a transaction, so a caller can add filters
// with it.
func (e *Engine) AddSublayer(wanted Sublayer) error {
	display, err := newDisplayData(wanted.Name, wanted.Description)
	if err != nil {
		return err
	}
	sublayer := sublayer0{
		subLayerKey: wanted.Key,
		displayData: *display,
		providerKey: wanted.Provider,
		weight:      ^uint16(0),
	}
	if wanted.Persistent {
		sublayer.flags = sublayerFlagPersistent
	}
	code := call(procSubLayerAdd, e.handle, uintptr(unsafe.Pointer(&sublayer)), 0)
	runtime.KeepAlive(display)
	if code != 0 && code != errAlreadyExists {
		return fmt.Errorf("FwpmSubLayerAdd0 %s: %w", wanted.Name, windows.Errno(code))
	}
	return nil
}

// DeleteSublayer needs every filter in it gone first, WFP has no cascade.
func (e *Engine) DeleteSublayer(key windows.GUID) error {
	code := call(procSubLayerDelete, e.handle, uintptr(unsafe.Pointer(&key)))
	if code != 0 && code != errSublayerAbsent {
		return fmt.Errorf("FwpmSubLayerDeleteByKey0: %w", windows.Errno(code))
	}
	return nil
}

// Condition is one clause of a filter: WFP ORs conditions on the same field and
// ANDs different fields.
type Condition struct {
	field windows.GUID
	value value0

	// keep holds what value points at while the engine may read it.
	keep any

	// spans: the value is a range, matched from its low end to its high one.
	spans bool
}

// RemotePort matches the port being connected to.
func RemotePort(port uint16) Condition {
	return Condition{
		field: conditionRemotePort,
		value: value0{kind: typeUint16, data: uintptr(port)},
	}
}

// RemotePortRange matches a port being connected to from [low] to [high], both
// included. Conditions on the remote port are ORed whatever their match.
func RemotePortRange(low, high uint16) Condition {
	value := &range0{
		low:  value0{kind: typeUint16, data: uintptr(low)},
		high: value0{kind: typeUint16, data: uintptr(high)},
	}
	return Condition{
		field: conditionRemotePort,
		value: value0{kind: typeRange, data: uintptr(unsafe.Pointer(value))},
		keep:  value,
		spans: true,
	}
}

// Protocol matches the IP protocol number: 6 is TCP, 17 is UDP.
func Protocol(number uint8) Condition {
	return Condition{
		field: conditionProtocol,
		value: value0{kind: typeUint8, data: uintptr(number)},
	}
}

// hostOrder is an IPv4 address as WFP takes it: the four octets as one number,
// most significant first.
func hostOrder(address netip.Addr) uint32 {
	octets := address.As4()
	return uint32(octets[0])<<24 | uint32(octets[1])<<16 |
		uint32(octets[2])<<8 | uint32(octets[3])
}

// RemoteAddress matches one address exactly. IPv4 travels as a number in host
// order, IPv6 as the sixteen bytes it is written in.
func RemoteAddress(address netip.Addr) Condition {
	if address.Is4() {
		return Condition{
			field: conditionRemoteAddress,
			value: value0{kind: typeUint32, data: uintptr(hostOrder(address))},
		}
	}
	bytes := new([16]byte)
	*bytes = address.As16()
	return Condition{
		field: conditionRemoteAddress,
		value: value0{kind: typeByteArray16, data: uintptr(unsafe.Pointer(bytes))},
		keep:  bytes,
	}
}

// RemotePrefix matches a subnet with WFP's address-and-mask shapes, compared by
// equality.
func RemotePrefix(prefix netip.Prefix) Condition {
	prefix = prefix.Masked()
	if prefix.Addr().Is4() {
		value := &v4AddrAndMask{addr: hostOrder(prefix.Addr())}
		if prefix.Bits() > 0 {
			value.mask = ^uint32(0) << (32 - prefix.Bits())
		}
		return Condition{
			field: conditionRemoteAddress,
			value: value0{kind: typeV4AddrMask, data: uintptr(unsafe.Pointer(value))},
			keep:  value,
		}
	}
	value := &v6AddrAndMask{
		addr:         prefix.Addr().As16(),
		prefixLength: uint8(prefix.Bits()),
	}
	return Condition{
		field: conditionRemoteAddress,
		value: value0{kind: typeV6AddrMask, data: uintptr(unsafe.Pointer(value))},
		keep:  value,
	}
}

// LocalInterface matches the interface by LUID.
func LocalInterface(luid uint64) Condition {
	value := new(uint64)
	*value = luid
	return Condition{
		field: conditionLocalInterface,
		value: value0{kind: typeUint64, data: uintptr(unsafe.Pointer(value))},
		keep:  value,
	}
}

// LocalPort matches the port on this side.
func LocalPort(port uint16) Condition {
	return Condition{
		field: conditionLocalPort,
		value: value0{kind: typeUint16, data: uintptr(port)},
	}
}

// ICMPType and ICMPCode are the local and remote port fields, which WFP reuses for
// ICMP: FWPM_CONDITION_ICMP_TYPE aliases FWPM_CONDITION_IP_LOCAL_PORT.
func ICMPType(kind uint16) Condition { return LocalPort(kind) }

func ICMPCode(code uint16) Condition { return RemotePort(code) }

// LocalPrefix matches the subnet of the local address, as fe80::/10 does for
// link-local traffic.
func LocalPrefix(prefix netip.Prefix) Condition {
	condition := RemotePrefix(prefix)
	condition.field = conditionLocalAddress
	return condition
}

// Loopback matches WFP's loopback flag rather than 127.0.0.0/8 and ::1, which
// covers a resolver on any loopback address.
func Loopback() Condition {
	return Condition{
		field: conditionFlags,
		value: value0{kind: typeUint32, data: uintptr(flagIsLoopback)},
	}
}

func ApplicationID(id *AppID) Condition {
	return Condition{
		field: conditionApplicationID,
		value: value0{kind: typeByteBlob, data: uintptr(unsafe.Pointer(id.blob))},
		keep:  id,
	}
}

// OtherCompartment matches a network compartment of its own, as a process
// isolated Windows container has: neither the host's nor an unspecified one.
func OtherCompartment() Condition {
	return Condition{
		field: conditionCompartmentID,
		value: value0{kind: typeUint32, data: defaultCompartment},
	}
}

func (c Condition) matchType() uint32 {
	if c.spans {
		return matchRange
	}
	switch c.field {
	case conditionFlags:
		return matchFlagsAllSet
	case conditionCompartmentID:
		return matchGreater
	default:
		return matchEqual
	}
}

type Filter struct {
	// Key names the filter for [Engine.DeleteFilter]. Zero lets the engine draw one.
	Key windows.GUID

	Name       string
	Layer      windows.GUID
	Sublayer   windows.GUID
	Provider   *windows.GUID
	Weight     uint8
	Permit     bool
	Conditions []Condition

	// Survives BFE stopping, and this process with it.
	Persistent bool

	// BootTime acts from TCP/IP start until BFE has started. The engine refuses it with Persistent.
	BootTime bool
}

// AddFilter installs one filter. Callers adding several wrap them in
// [Engine.InTransaction].
func (e *Engine) AddFilter(wanted Filter) error {
	display, err := newDisplayData(wanted.Name, "")
	if err != nil {
		return err
	}

	conditions := make([]filterCondition0, 0, len(wanted.Conditions))
	for _, condition := range wanted.Conditions {
		conditions = append(conditions, filterCondition0{
			fieldKey:  condition.field,
			matchType: condition.matchType(),
			value:     condition.value,
		})
	}
	filter := newFilter0(wanted, display, conditions)

	var id uint64
	code := call(procFilterAdd, e.handle,
		uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(display)
	runtime.KeepAlive(conditions)
	runtime.KeepAlive(wanted.Conditions)
	if code != 0 {
		return fmt.Errorf("FwpmFilterAdd0 %s: %w", wanted.Name, windows.Errno(code))
	}
	return nil
}

// newFilter0 is separate so the test can read the flags back: a lifetime bit
// landing in padding would fail silently.
func newFilter0(wanted Filter, display *displayData0, conditions []filterCondition0) filter0 {
	action := uint32(actionBlock)
	if wanted.Permit {
		action = actionPermit
	}
	filter := filter0{
		filterKey:           wanted.Key,
		displayData:         *display,
		providerKey:         wanted.Provider,
		layerKey:            wanted.Layer,
		subLayerKey:         wanted.Sublayer,
		weight:              value0{kind: typeUint8, data: uintptr(wanted.Weight)},
		numFilterConditions: uint32(len(conditions)),
		action:              action0{kind: action},
	}
	if wanted.Persistent {
		filter.flags |= filterFlagPersistent
	}
	if wanted.BootTime {
		filter.flags |= filterFlagBootTime
	}
	if len(conditions) > 0 {
		filter.filterCondition = &conditions[0]
	}
	return filter
}

// Scope picks which filters an enumeration sees. Once BFE is up, boot-time filters
// live in the registry, so only [BootTime] lists them.
type Scope uint32

const (
	// Live is everything standing, BFE-disabled filters included, as a release must
	// remove them.
	Live Scope = enumFlagIncludeDisabled

	// Enforcing is only what decides traffic, so it misses BFE-disabled filters.
	Enforcing Scope = 0

	// What will act at the next boot, before BFE is up.
	BootTime Scope = enumFlagBootTimeOnly
)

// DeleteFilter removes the filter added under [key]. One already gone is no failure.
func (e *Engine) DeleteFilter(key windows.GUID) error {
	code := call(procFilterDeleteByKey, e.handle, uintptr(unsafe.Pointer(&key)))
	if code != 0 && code != errFilterAbsent {
		return fmt.Errorf("FwpmFilterDeleteByKey0: %w", windows.Errno(code))
	}
	return nil
}

// DeleteFiltersIn removes every filter of [sublayer] on [layers] and answers
// how many went. No transaction of its own, so a replacement can be one swap.
func (e *Engine) DeleteFiltersIn(sublayer windows.GUID, scope Scope, layers ...windows.GUID) (int, error) {
	return e.DeleteFiltersOf(sublayer, nil, scope, layers...)
}

// DeleteFiltersOf is [Engine.DeleteFiltersIn] narrowed to one provider's
// filters. A nil provider is every provider.
func (e *Engine) DeleteFiltersOf(
	sublayer windows.GUID, provider *windows.GUID, scope Scope, layers ...windows.GUID,
) (int, error) {
	deleted := 0
	for _, layer := range layers {
		keys, err := e.filterKeysIn(sublayer, provider, scope, layer)
		if err != nil {
			return deleted, err
		}
		for index := range keys {
			code := call(procFilterDeleteByKey, e.handle,
				uintptr(unsafe.Pointer(&keys[index])))
			if code != 0 && code != errFilterAbsent {
				return deleted, fmt.Errorf("FwpmFilterDeleteByKey0: %w", windows.Errno(code))
			}
			deleted++
		}
	}
	return deleted, nil
}

// CountFiltersIn counts ours without touching them, which tells a machine blocking
// since boot from one where nothing went in.
func (e *Engine) CountFiltersIn(sublayer windows.GUID, scope Scope, layers ...windows.GUID) (int, error) {
	return e.CountFiltersOf(sublayer, nil, scope, layers...)
}

// CountFiltersOf counts one provider's filters of [sublayer]. A nil provider is every one.
func (e *Engine) CountFiltersOf(
	sublayer windows.GUID, provider *windows.GUID, scope Scope, layers ...windows.GUID,
) (int, error) {
	found, _, err := e.SurveyFiltersOf(sublayer, provider, scope, layers...)
	return found, err
}

// SurveyFiltersOf is [Engine.CountFiltersOf] with what the filters counted
// decide, read in the same pass.
func (e *Engine) SurveyFiltersOf(
	sublayer windows.GUID, provider *windows.GUID, scope Scope, layers ...windows.GUID,
) (int, Composition, error) {
	var composition Composition
	found := 0
	for _, layer := range layers {
		err := e.eachFilterIn(sublayer, provider, scope, layer, func(filter *filter0) {
			found++
			composition.add(filter)
		})
		if err != nil {
			return found, composition, err
		}
	}
	return found, composition, nil
}

// SurveyFiltersKeyed is [Engine.SurveyFiltersOf] over the filters of [keys]
// alone, for a set in a sublayer it shares.
func (e *Engine) SurveyFiltersKeyed(
	sublayer windows.GUID, keys []windows.GUID, scope Scope, layers ...windows.GUID,
) (int, Composition, error) {
	var composition Composition
	found := 0
	for _, layer := range layers {
		err := e.eachFilterIn(sublayer, nil, scope, layer, func(filter *filter0) {
			if slices.Contains(keys, filter.filterKey) {
				found++
				composition.add(filter)
			}
		})
		if err != nil {
			return found, composition, err
		}
	}
	return found, composition, nil
}

// filterKeysIn lists keys, since a boot-time filter has no ID in the running
// engine.
func (e *Engine) filterKeysIn(
	sublayer windows.GUID, provider *windows.GUID, scope Scope, layer windows.GUID,
) ([]windows.GUID, error) {
	var keys []windows.GUID
	err := e.eachFilterIn(sublayer, provider, scope, layer, func(filter *filter0) {
		keys = append(keys, filter.filterKey)
	})
	return keys, err
}

// eachFilterIn hands [visit] every filter of [sublayer] on [layer], valid only
// for the length of the call.
func (e *Engine) eachFilterIn(
	sublayer windows.GUID, provider *windows.GUID, scope Scope, layer windows.GUID,
	visit func(*filter0),
) error {
	// No conditions and any action: every filter of the layer.
	template := filterEnumTemplate0{
		layerKey:   layer,
		flags:      uint32(scope),
		actionMask: actionAny,
	}

	var enumeration uintptr
	code := call(procFilterEnumBegin, e.handle,
		uintptr(unsafe.Pointer(&template)), uintptr(unsafe.Pointer(&enumeration)))
	runtime.KeepAlive(template)
	if code != 0 {
		return fmt.Errorf("FwpmFilterCreateEnumHandle0: %w", windows.Errno(code))
	}
	defer call(procFilterEnumEnd, e.handle, enumeration)

	for {
		var page **filter0
		var count uint32
		code = call(procFilterEnum, e.handle, enumeration, enumPage,
			uintptr(unsafe.Pointer(&page)), uintptr(unsafe.Pointer(&count)))
		if code != 0 {
			return fmt.Errorf("FwpmFilterEnum0: %w", windows.Errno(code))
		}
		for _, filter := range unsafe.Slice(page, count) {
			if filter.subLayerKey == sublayer && ownedBy(filter, provider) {
				visit(filter)
			}
		}
		// An empty page is freed too.
		if page != nil {
			call(procFreeMemory, uintptr(unsafe.Pointer(&page)))
		}
		if count < enumPage {
			return nil
		}
	}
}

// Composition is a set of filters reduced to what they decide: layer, weight,
// action and conditions, without names, keys or lifetimes, so the set put in
// and the set read back from the engine compare equal.
type Composition struct {
	shapes [][sha256.Size]byte

	// The blocks among the filters, by whether a condition narrows them.
	unconditional, conditional int
}

func (c *Composition) add(filter *filter0) {
	c.shapes = append(c.shapes, shapeOf(filter))
	if filter.action.kind != actionBlock {
		return
	}
	if filter.numFilterConditions == 0 {
		c.unconditional++
	} else {
		c.conditional++
	}
}

// Blocks counts the blocking filters: an unconditional one blocks its whole
// layer, a conditional one only what its conditions match.
func (c Composition) Blocks() (unconditional, conditional int) {
	return c.unconditional, c.conditional
}

// ComposedOf is [filter] as [Engine.SurveyFiltersOf] will read it back.
func ComposedOf(filter Filter) Composition {
	conditions := make([]filterCondition0, 0, len(filter.Conditions))
	for _, condition := range filter.Conditions {
		conditions = append(conditions, filterCondition0{
			fieldKey:  condition.field,
			matchType: condition.matchType(),
			value:     condition.value,
		})
	}
	raw := newFilter0(filter, &displayData0{}, conditions)
	var composition Composition
	composition.add(&raw)
	runtime.KeepAlive(conditions)
	runtime.KeepAlive(filter.Conditions)
	return composition
}

func (c *Composition) Add(other Composition) {
	c.shapes = append(c.shapes, other.shapes...)
	c.unconditional += other.unconditional
	c.conditional += other.conditional
}

// Digest does not depend on the order the filters were added or listed in.
func (c Composition) Digest() string {
	if len(c.shapes) == 0 {
		return ""
	}
	sorted := slices.Clone(c.shapes)
	slices.SortFunc(sorted, func(a, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
	sum := sha256.New()
	for _, shape := range sorted {
		sum.Write(shape[:])
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// shapeOf orders the conditions, which the engine may hand back in another order.
func shapeOf(filter *filter0) [sha256.Size]byte {
	var conditions [][]byte
	if filter.numFilterConditions > 0 && filter.filterCondition != nil {
		for _, condition := range unsafe.Slice(filter.filterCondition, filter.numFilterConditions) {
			encoded := binary.LittleEndian.AppendUint32(guidBytes(condition.fieldKey), condition.matchType)
			conditions = append(conditions, append(encoded, valueBytes(condition.value)...))
		}
	}
	slices.SortFunc(conditions, bytes.Compare)

	sum := sha256.New()
	sum.Write(guidBytes(filter.layerKey))
	sum.Write(valueBytes(filter.weight))
	sum.Write(binary.LittleEndian.AppendUint32(nil, filter.action.kind))
	for _, condition := range conditions {
		sum.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(condition))))
		sum.Write(condition)
	}
	var shape [sha256.Size]byte
	sum.Sum(shape[:0])
	return shape
}

func guidBytes(key windows.GUID) []byte {
	return slices.Clone(unsafe.Slice((*byte)(unsafe.Pointer(&key)), unsafe.Sizeof(key)))
}

// valueBytes reads the value a [value0] carries or points at. A kind this
// package never writes is its tag alone.
func valueBytes(value value0) []byte {
	encoded := binary.LittleEndian.AppendUint32(nil, value.kind)
	pointer := *(*unsafe.Pointer)(unsafe.Pointer(&value.data))
	switch value.kind {
	case typeUint8, typeUint16, typeUint32:
		return binary.LittleEndian.AppendUint32(encoded, uint32(value.data))
	case typeUint64:
		return binary.LittleEndian.AppendUint64(encoded, *(*uint64)(pointer))
	case typeByteArray16:
		return append(encoded, unsafe.Slice((*byte)(pointer), 16)...)
	case typeV4AddrMask:
		mask := (*v4AddrAndMask)(pointer)
		encoded = binary.LittleEndian.AppendUint32(encoded, mask.addr)
		return binary.LittleEndian.AppendUint32(encoded, mask.mask)
	case typeV6AddrMask:
		mask := (*v6AddrAndMask)(pointer)
		return append(append(encoded, mask.addr[:]...), mask.prefixLength)
	case typeRange:
		span := (*range0)(pointer)
		return append(append(encoded, valueBytes(span.low)...), valueBytes(span.high)...)
	case typeByteBlob:
		blob := (*byteBlob)(pointer)
		if blob == nil || blob.data == nil {
			return encoded
		}
		return append(encoded, unsafe.Slice(blob.data, blob.size)...)
	default:
		return encoded
	}
}

// ownedBy matches a filter to [provider], every filter when it is nil.
func ownedBy(filter *filter0, provider *windows.GUID) bool {
	if provider == nil {
		return true
	}
	return filter.providerKey != nil && *filter.providerKey == *provider
}

// AppID is WFP's identity of an executable, allocated by the engine and freed back
// to it, or made here by [DeviceApplicationID].
type AppID struct {
	blob *byteBlob
	made bool
}

// DeviceApplicationID names an executable by its device path without opening it,
// in the form the engine answers: lowercase and terminated.
func DeviceApplicationID(devicePath string) (*AppID, error) {
	units, err := windows.UTF16FromString(strings.ToLower(devicePath))
	if err != nil {
		return nil, err
	}
	raw := unsafe.Slice((*uint8)(unsafe.Pointer(&units[0])), 2*len(units))
	return &AppID{blob: &byteBlob{size: uint32(len(raw)), data: &raw[0]}, made: true}, nil
}

// CurrentApplicationID names the running executable. The manager and the tunnel
// child are one file, so the name observer's forwarded queries pass the
// manager's own filter.
func CurrentApplicationID() (*AppID, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return ApplicationIDOf(executable)
}

func ApplicationIDOf(executable string) (*AppID, error) {
	if err := modfwpuclnt.Load(); err != nil {
		return nil, fmt.Errorf("fwpuclnt.dll: %w", err)
	}
	path, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return nil, err
	}

	var blob *byteBlob
	code := call(procAppIDFromFileName,
		uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&blob)))
	runtime.KeepAlive(path)
	if code != 0 {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0: %w", windows.Errno(code))
	}
	return &AppID{blob: blob}, nil
}

func (a *AppID) Free() {
	if a == nil || a.blob == nil {
		return
	}
	if a.made {
		a.blob = nil
		return
	}
	call(procFreeMemory, uintptr(unsafe.Pointer(&a.blob)))
	a.blob = nil
}

func newDisplayData(name, description string) (*displayData0, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	description16, err := windows.UTF16PtrFromString(description)
	if err != nil {
		return nil, err
	}
	return &displayData0{name: name16, description: description16}, nil
}

// call returns the DWORD the Fwpm* functions answer. They do not set the last error.
//
//go:uintptrescapes
func call(proc *windows.LazyProc, arguments ...uintptr) uint32 {
	result, _, _ := syscall.SyscallN(proc.Addr(), arguments...)
	return uint32(result)
}
