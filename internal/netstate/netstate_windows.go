package netstate

import (
	"context"
	"errors"
	"maps"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// The Network List Manager's connectivity is a probe result, the same as the tray
// icon's, the routing table looks the same behind a captive portal.
var (
	classNetworkListManager = windows.GUID{
		Data1: 0xDCB00C01,
		Data2: 0x570F,
		Data3: 0x4A9B,
		Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B},
	}
	interfaceNetworkListManager = windows.GUID{
		Data1: 0xDCB00000,
		Data2: 0x570F,
		Data3: 0x4A9B,
		Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B},
	}
	interfacePropertyBag = windows.GUID{
		Data1: 0x55272A00,
		Data2: 0x42CB,
		Data3: 0x11CE,
		Data4: [8]byte{0x81, 0x35, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51},
	}
)

// NLM_INTERNET_CONNECTIVITY_WEBHIJACK, read under NA_InternetConnectivityV4 and V6.
// Windows 11 sets undocumented bits beside it (0x240 on a plain home network).
const internetConnectivityWebHijack = 0x1

var connectivityProperties = [...]string{"NA_InternetConnectivityV4", "NA_InternetConnectivityV6"}

// NLM_CONNECTIVITY. Only the two internet bits mean something outside answered.
const (
	connectivityDisconnected = 0x0000
	connectivityIPv4Internet = 0x0040
	connectivityIPv6Internet = 0x0400

	// connectivityKnown is every defined bit, a value outside it means a miscounted vtable.
	connectivityKnown = 0x0001 | 0x0002 | 0x0010 | 0x0020 | 0x0040 |
		0x0100 | 0x0200 | 0x0400
)

const (
	variantInt32        = 3  // VT_I4
	variantUint32       = 19 // VT_UI4
	coinitMultithreaded = 0x0
	resultChangedMode   = 0x80010106
	resultFalse         = 0x00000001 // This thread was already in an apartment.
)

var (
	ole32                 = windows.NewLazySystemDLL("ole32.dll")
	procCoCreateInstance  = ole32.NewProc("CoCreateInstance")
	procVariantClear      = windows.NewLazySystemDLL("oleaut32.dll").NewProc("VariantClear")
	errManagerUnavailable = errors.New("the network list manager did not answer")
)

// networkListManager is INetworkListManager. The four IDispatch slots precede its
// own methods.
type networkListManager struct {
	vtable *networkListManagerVtbl
}

// The slots before getNetworkConnections are named so the offset can be checked
// against the Windows declaration.
type networkListManagerVtbl struct {
	queryInterface   uintptr
	addRef           uintptr
	release          uintptr
	getTypeInfoCount uintptr
	getTypeInfo      uintptr
	getIDsOfNames    uintptr
	invoke           uintptr

	getNetworks           uintptr
	getNetwork            uintptr
	getNetworkConnections uintptr
}

// enumNetworkConnections is IEnumNetworkConnections, IDispatch-derived as well.
type enumNetworkConnections struct {
	vtable *enumNetworkConnectionsVtbl
}

type enumNetworkConnectionsVtbl struct {
	queryInterface   uintptr
	addRef           uintptr
	release          uintptr
	getTypeInfoCount uintptr
	getTypeInfo      uintptr
	getIDsOfNames    uintptr
	invoke           uintptr

	newEnum uintptr
	next    uintptr
}

// networkConnection is INetworkConnection: one adapter's view of one network.
type networkConnection struct {
	vtable *networkConnectionVtbl
}

type networkConnectionVtbl struct {
	queryInterface   uintptr
	addRef           uintptr
	release          uintptr
	getTypeInfoCount uintptr
	getTypeInfo      uintptr
	getIDsOfNames    uintptr
	invoke           uintptr

	getNetwork            uintptr
	isConnectedToInternet uintptr
	isConnected           uintptr
	getConnectivity       uintptr
	getConnectionID       uintptr
	getAdapterID          uintptr
}

// unknown is IUnknown, enough for INetwork, of which only the property bag is
// asked.
type unknown struct {
	vtable *unknownVtbl
}

type unknownVtbl struct {
	queryInterface uintptr
	addRef         uintptr
	release        uintptr
}

// propertyBag is IPropertyBag, which INetwork hands out and INetworkConnection,
// despite the documentation, does not (E_NOINTERFACE on Windows 11 26200).
type propertyBag struct {
	vtable *propertyBagVtbl
}

type propertyBagVtbl struct {
	queryInterface uintptr
	addRef         uintptr
	release        uintptr
	read           uintptr
	write          uintptr
}

// variant is the 64-bit VARIANT layout. Only four-byte integers are read.
type variant struct {
	vt       uint16
	reserved [3]uint16
	value    uint64
	_        uint64
}

// reading is NLM_CONNECTIVITY and the NLM_INTERNET_CONNECTIVITY flags
// explaining it. said is whether any property bag answered, and unread whether a
// connection could not be read, so a missing bit proves nothing.
type reading struct {
	mask   uint32
	flags  uint32
	said   bool
	unread bool
}

func (r reading) merge(other reading) reading {
	return reading{
		mask:   r.mask | other.mask,
		flags:  r.flags | other.flags,
		said:   r.said || other.said,
		unread: r.unread || other.unread,
	}
}

// connections hands every NLM connection to [visit]. partial is one that could
// not be read.
type connections func(visit func(adapter windows.GUID, answered reading)) (partial bool, err error)

// snapshot is one walk over NLM's connections, from which both [Query] and
// [Internet] answer: their callers ask in the same moments, and the walk, not
// the portal properties, is the most of what one costs (about 7 ms against 1.5).
type snapshot struct {
	adapters []adapterReading
	partial  bool
	internet reaches
}

// adapterReading is one connection's answer. luid is zero for an adapter the
// machine could not name.
type adapterReading struct {
	luid     uint64
	answered reading
}

// recentSnapshot answers nil once NLM has not answered within the limit.
var recentSnapshot = &recentState[*snapshot]{ask: askSnapshot, now: time.Now, limit: askLimit}

func askSnapshot(context.Context, uint64) *snapshot {
	return snapshotOf(eachConnection, winipcfg.LUIDFromGUID)
}

// snapshotOf is nil when the enumerator itself failed.
func snapshotOf(each connections, luidOf func(*windows.GUID) (winipcfg.LUID, error)) *snapshot {
	taken := &snapshot{internet: reaches{byLUID: map[uint64]Reach{}}}
	partial, err := each(func(adapter windows.GUID, answered reading) {
		var named uint64
		if luid, err := luidOf(&adapter); err == nil {
			named = uint64(luid)
		} else {
			taken.internet.partial = true
		}
		taken.adapters = append(taken.adapters, adapterReading{luid: named, answered: answered})
	})
	if err != nil {
		return nil
	}
	taken.partial = partial
	taken.internet.partial = taken.internet.partial || partial
	for _, adapter := range taken.adapters {
		if adapter.luid == 0 {
			continue
		}
		reach := taken.internet.byLUID[adapter.luid]
		reach.V4 = reach.V4 || adapter.answered.mask&connectivityIPv4Internet != 0
		reach.V6 = reach.V6 || adapter.answered.mask&connectivityIPv6Internet != 0
		if reach.V4 || reach.V6 {
			taken.internet.byLUID[adapter.luid] = reach
		}
	}
	return taken
}

// connectivity is what every connection but the one on the adapter [exclude]
// says, ORed together. Zero excludes nothing. An adapter the machine could not
// name may be the excluded one, so it reads as unread.
func (s *snapshot) connectivity(exclude uint64) reading {
	answer := reading{unread: s.partial}
	for _, adapter := range s.adapters {
		switch {
		case exclude == 0:
			answer = answer.merge(adapter.answered)
		case adapter.luid == 0:
			answer.unread = true
		case adapter.luid != exclude:
			answer = answer.merge(adapter.answered)
		}
	}
	return answer
}

// Query answers whether anything outside answers through any adapter but [exclude],
// the tunnel's own LUID, whose probe would travel through the tunnel. Zero excludes
// nothing. Answers are cached for [answerStands].
func Query(exclude uint64) State {
	taken := recentSnapshot.query(0)
	if taken == nil {
		return Unknown
	}
	return taken.connectivity(exclude).state()
}

// Reach is the families NLM saw reach the internet through one adapter.
type Reach struct{ V4, V6 bool }

// Of reads [family], AF_INET or AF_INET6.
func (r Reach) Of(family uint16) bool {
	if family == windows.AF_INET6 {
		return r.V6
	}
	return r.V4
}

// reaches is, when partial, only the adapters that could be read.
type reaches struct {
	byLUID  map[uint64]Reach
	partial bool
}

// wholeInternet is nil unless every connection was read: an adapter missing from
// a partial answer has not lost the internet.
func (s *snapshot) wholeInternet() map[uint64]Reach {
	if s == nil || s.internet.partial {
		return nil
	}
	return s.internet.byLUID
}

// Internet names, by LUID, the adapters NLM sees reach the internet, the tunnel's
// own included, or those it could read. nil once NLM has not answered within the
// limit. Answers are cached for [answerStands] and are not to be modified.
func Internet() map[uint64]Reach {
	if taken := recentSnapshot.query(0); taken != nil {
		return taken.internet.byLUID
	}
	return nil
}

// internetEvery: NLM changes its mind on probes of its own, and a router without
// WAN moves no route or address as it does.
const internetEvery = 5 * time.Second

// internetWatch walks NLM once a period however many watch: under a session
// both the network watch and the default-route monitor do.
var internetWatch = &internetWatchers{
	read:  func() map[uint64]Reach { return recentSnapshot.query(0).wholeInternet() },
	after: time.After,
	every: internetEvery,
}

// WatchInternet calls [changed] whenever [Internet] names other adapters or
// families than it last told this caller, until the returned function is called.
// An unanswered or partial reading is no change.
func WatchInternet(changed func()) (stop func()) {
	return internetWatch.watch(changed)
}

// internetWatchers polls only while anyone watches.
type internetWatchers struct {
	read  func() map[uint64]Reach
	after func(time.Duration) <-chan time.Time
	every time.Duration

	mutex    sync.Mutex
	watchers []*internetWatcher
	polling  *internetPoll
}

type internetPoll struct{ stopped, done chan struct{} }

// internetWatcher is told under its own mutex, so that its stop returns only
// once it is no longer being told, another watcher's call does not hold it.
type internetWatcher struct {
	mutex   sync.Mutex
	last    map[uint64]Reach
	changed func()
	stopped bool
}

func (w *internetWatchers) watch(changed func()) func() {
	watcher := &internetWatcher{last: w.read(), changed: changed}
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.watchers = append(w.watchers, watcher)
	if w.polling == nil {
		w.polling = &internetPoll{stopped: make(chan struct{}), done: make(chan struct{})}
		go w.poll(w.polling)
	}
	return func() { w.unwatch(watcher) }
}

func (w *internetWatchers) unwatch(watcher *internetWatcher) {
	watcher.mutex.Lock()
	watcher.stopped = true
	watcher.mutex.Unlock()

	w.mutex.Lock()
	w.watchers = slices.DeleteFunc(w.watchers, func(other *internetWatcher) bool { return other == watcher })
	var ending *internetPoll
	if len(w.watchers) == 0 {
		ending, w.polling = w.polling, nil
	}
	w.mutex.Unlock()
	if ending != nil {
		close(ending.stopped)
		<-ending.done
	}
}

func (w *internetWatchers) poll(polling *internetPoll) {
	defer close(polling.done)
	for {
		select {
		case <-polling.stopped:
			return
		case <-w.after(w.every):
		}
		now := w.read()
		if now == nil {
			continue
		}
		w.mutex.Lock()
		if w.polling != polling {
			w.mutex.Unlock()
			return
		}
		watchers := slices.Clone(w.watchers)
		w.mutex.Unlock()
		for _, watcher := range watchers {
			watcher.hear(now)
		}
	}
}

func (watcher *internetWatcher) hear(now map[uint64]Reach) {
	watcher.mutex.Lock()
	defer watcher.mutex.Unlock()
	if watcher.stopped || watcher.last != nil && maps.Equal(now, watcher.last) {
		return
	}
	watcher.last = now
	watcher.changed()
}

// state lets one connection with internet outrank a portal on another, and one
// that could not be read outrank the lack of it.
func (r reading) state() State {
	switch {
	case r.mask&(connectivityIPv4Internet|connectivityIPv6Internet) != 0:
		return Validated
	case r.unread:
		return Unknown
	case r.flags&internetConnectivityWebHijack != 0:
		return Portal
	default:
		return Unvalidated
	}
}

// connectionRead is one connection's answer, or why it had none.
type connectionRead struct {
	adapter  windows.GUID
	answered reading
	err      error
}

// walk hands [visit] every connection [next] yields. One that could not be read
// leaves the walk partial rather than ending it: the others' answers stand, and
// only the enumerator failing loses them.
func walk(next func() (connectionRead, bool, error), visit func(windows.GUID, reading)) (partial bool, err error) {
	for {
		read, more, err := next()
		if err != nil {
			return false, err
		}
		if !more {
			return partial, nil
		}
		if read.err != nil {
			partial = true
			continue
		}
		visit(read.adapter, read.answered)
	}
}

// eachConnection hands every NLM connection to [visit], kept apart from [Query]
// so tests can check the hand-counted vtables against the machine.
func eachConnection(visit func(adapter windows.GUID, answered reading)) (partial bool, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	entered, err := enterApartment()
	if err != nil {
		return false, err
	}
	if entered {
		defer windows.CoUninitialize()
	}

	var manager *networkListManager
	result, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&classNetworkListManager)),
		0,
		windows.CLSCTX_INPROC_SERVER|windows.CLSCTX_LOCAL_SERVER,
		uintptr(unsafe.Pointer(&interfaceNetworkListManager)),
		uintptr(unsafe.Pointer(&manager)),
	)
	if int32(result) < 0 || manager == nil {
		return false, errManagerUnavailable
	}
	defer syscall.SyscallN(manager.vtable.release, uintptr(unsafe.Pointer(manager)))

	var connections *enumNetworkConnections
	result, _, _ = syscall.SyscallN(
		manager.vtable.getNetworkConnections,
		uintptr(unsafe.Pointer(manager)),
		uintptr(unsafe.Pointer(&connections)),
	)
	if int32(result) < 0 || connections == nil {
		return false, errManagerUnavailable
	}
	defer syscall.SyscallN(connections.vtable.release, uintptr(unsafe.Pointer(connections)))

	return walk(func() (connectionRead, bool, error) {
		var connection *networkConnection
		var fetched uint32
		result, _, _ := syscall.SyscallN(
			connections.vtable.next,
			uintptr(unsafe.Pointer(connections)),
			1,
			uintptr(unsafe.Pointer(&connection)),
			uintptr(unsafe.Pointer(&fetched)),
		)
		if int32(result) < 0 {
			return connectionRead{}, false, errManagerUnavailable
		}
		if fetched == 0 || connection == nil {
			return connectionRead{}, false, nil
		}
		defer syscall.SyscallN(connection.vtable.release, uintptr(unsafe.Pointer(connection)))
		adapter, answered, err := connection.read()
		return connectionRead{adapter: adapter, answered: answered, err: err}, true, nil
	}, visit)
}

func (c *networkConnection) read() (windows.GUID, reading, error) {
	var adapter windows.GUID
	result, _, _ := syscall.SyscallN(
		c.vtable.getAdapterID,
		uintptr(unsafe.Pointer(c)),
		uintptr(unsafe.Pointer(&adapter)),
	)
	if int32(result) < 0 {
		return adapter, reading{}, errManagerUnavailable
	}
	var mask uint32
	result, _, _ = syscall.SyscallN(
		c.vtable.getConnectivity,
		uintptr(unsafe.Pointer(c)),
		uintptr(unsafe.Pointer(&mask)),
	)
	if int32(result) < 0 {
		return adapter, reading{}, errManagerUnavailable
	}
	flags, said := c.internetConnectivity()
	return adapter, reading{mask: mask, flags: flags, said: said}, nil
}

// internetConnectivity reads both families' flags. A network without the property
// or the bag has named no portal.
func (c *networkConnection) internetConnectivity() (flags uint32, said bool) {
	var network *unknown
	result, _, _ := syscall.SyscallN(
		c.vtable.getNetwork,
		uintptr(unsafe.Pointer(c)),
		uintptr(unsafe.Pointer(&network)),
	)
	if int32(result) < 0 || network == nil {
		return 0, false
	}
	defer syscall.SyscallN(network.vtable.release, uintptr(unsafe.Pointer(network)))
	var bag *propertyBag
	result, _, _ = syscall.SyscallN(
		network.vtable.queryInterface,
		uintptr(unsafe.Pointer(network)),
		uintptr(unsafe.Pointer(&interfacePropertyBag)),
		uintptr(unsafe.Pointer(&bag)),
	)
	if int32(result) < 0 || bag == nil {
		return 0, false
	}
	defer syscall.SyscallN(bag.vtable.release, uintptr(unsafe.Pointer(bag)))
	for _, name := range connectivityProperties {
		if value, ok := bag.readInteger(name); ok {
			flags |= value
			said = true
		}
	}
	return flags, said
}

func (b *propertyBag) readInteger(name string) (uint32, bool) {
	key, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var value variant
	result, _, _ := syscall.SyscallN(
		b.vtable.read,
		uintptr(unsafe.Pointer(b)),
		uintptr(unsafe.Pointer(key)),
		uintptr(unsafe.Pointer(&value)),
		0,
	)
	if int32(result) < 0 {
		return 0, false
	}
	switch value.vt {
	case variantInt32, variantUint32:
		return uint32(value.value), true
	default:
		procVariantClear.Call(uintptr(unsafe.Pointer(&value)))
		return 0, false
	}
}

// enterApartment answers whether CoUninitialize is owed. A thread already in
// another apartment model is used as it is.
func enterApartment() (bool, error) {
	err := windows.CoInitializeEx(0, coinitMultithreaded)
	if err == nil {
		return true, nil
	}
	var code syscall.Errno
	if !errors.As(err, &code) {
		return false, err
	}
	switch uint32(code) {
	case resultFalse:
		return true, nil
	case resultChangedMode:
		return false, nil
	default:
		return false, err
	}
}
