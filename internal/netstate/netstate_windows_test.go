package netstate

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/within"
)

// A miscounted vtable slot calls a neighbouring method that answers plausibly, the
// machine's own adapters and the eight defined bits catch it.
func TestEveryConnectionIsAnAdapterWithAConnectivity(t *testing.T) {
	visited := 0
	_, err := eachConnection(func(adapter windows.GUID, answered reading) {
		visited++
		if answered.mask&^uint32(connectivityKnown) != 0 {
			t.Errorf("a connectivity of %#x is outside NLM_CONNECTIVITY", answered.mask)
		}
		if _, err := winipcfg.LUIDFromGUID(&adapter); err != nil {
			t.Errorf("the adapter %v is no interface of this machine: %v", adapter, err)
		}
	})
	if err != nil {
		t.Fatalf("eachConnection() failed: %v", err)
	}
	if visited == 0 {
		t.Skip("this machine has no connection to read")
	}
}

// A wrong IID or slot fails here instead of reading every portal as open internet.
func TestConnectionsNameTheirInternetConnectivity(t *testing.T) {
	visited, said := 0, false
	_, err := eachConnection(func(_ windows.GUID, answered reading) {
		visited++
		said = said || answered.said
		internet := answered.mask&(connectivityIPv4Internet|connectivityIPv6Internet) != 0
		if internet && answered.flags&internetConnectivityWebHijack != 0 {
			t.Errorf("a connection with internet (%#x) is held at a portal (%#x)", answered.mask, answered.flags)
		}
	})
	if err != nil {
		t.Fatalf("eachConnection() failed: %v", err)
	}
	if visited == 0 {
		t.Skip("this machine has no connection to read")
	}
	if !said {
		t.Fatal("no network on this machine named its internet connectivity")
	}
}

func TestInternetAnywhereOutranksAPortal(t *testing.T) {
	for _, c := range []struct {
		answer reading
		want   State
	}{
		{reading{mask: connectivityIPv4Internet, flags: internetConnectivityWebHijack}, Validated},
		{reading{mask: connectivityIPv6Internet}, Validated},
		{reading{mask: 0x0010, flags: internetConnectivityWebHijack}, Portal},
		{reading{mask: 0x0010, flags: 0x2}, Unvalidated},
		{reading{mask: connectivityDisconnected}, Unvalidated},
		{reading{mask: connectivityIPv4Internet, unread: true}, Validated},
		{reading{mask: 0x0010, flags: internetConnectivityWebHijack, unread: true}, Unknown},
		{reading{mask: 0x0010, unread: true}, Unknown},
	} {
		if got := c.answer.state(); got != c.want {
			t.Errorf("%+v.state() = %q, want %q", c.answer, got, c.want)
		}
	}
}

func TestLeavingAnAdapterOutTakesOnlyItsAnswer(t *testing.T) {
	taken := snapshotOf(eachConnection, winipcfg.LUIDFromGUID)
	if taken == nil {
		t.Fatal("snapshotOf() named no answer")
	}
	for _, skipped := range taken.adapters {
		if skipped.luid == 0 {
			continue
		}
		want := reading{unread: taken.partial}
		for _, adapter := range taken.adapters {
			if adapter.luid != skipped.luid {
				want = want.merge(adapter.answered)
			}
		}
		if got := taken.connectivity(skipped.luid); got != want {
			t.Errorf("connectivity() without %#x = %+v, want %+v", skipped.luid, got, want)
		}
	}
}

// connectionsOf yields [reads] in turn, as the enumerator would.
func connectionsOf(reads ...connectionRead) connections {
	return func(visit func(windows.GUID, reading)) (bool, error) {
		return walk(func() (connectionRead, bool, error) {
			if len(reads) == 0 {
				return connectionRead{}, false, nil
			}
			read := reads[0]
			reads = reads[1:]
			return read, true, nil
		}, visit)
	}
}

// One connection NLM cannot describe takes nothing from the others, in whichever
// place the enumerator hands it out. Only the enumerator failing loses them all.
func TestAnUnreadableConnectionLeavesTheOthersStanding(t *testing.T) {
	ethernet := connectionRead{adapter: windows.GUID{Data1: 7}, answered: reading{mask: connectivityIPv4Internet}}
	portal := connectionRead{adapter: windows.GUID{Data1: 9}, answered: reading{mask: 0x0010, flags: internetConnectivityWebHijack}}
	broken := connectionRead{err: errManagerUnavailable}
	luidOf := func(adapter *windows.GUID) (winipcfg.LUID, error) { return winipcfg.LUID(adapter.Data1), nil }

	for _, order := range [][]connectionRead{{ethernet, broken}, {broken, ethernet}} {
		taken := snapshotOf(connectionsOf(order...), luidOf)
		if taken == nil {
			t.Fatal("snapshotOf() named no answer")
		}
		if got := taken.connectivity(0).state(); got != Validated {
			t.Errorf("Ethernet with internet beside an unreadable connection is %q, want %q", got, Validated)
		}
		if !taken.internet.byLUID[7].V4 {
			t.Errorf("the adapters reaching the internet were %+v, want Ethernet among them", taken.internet.byLUID)
		}
		if whole := taken.wholeInternet(); whole != nil {
			t.Errorf("a partial reading was whole: %v", whole)
		}
	}

	for _, order := range [][]connectionRead{{portal, broken}, {broken, portal}} {
		taken := snapshotOf(connectionsOf(order...), luidOf)
		if taken == nil {
			t.Fatal("snapshotOf() named no answer")
		}
		if got := taken.connectivity(0).state(); got != Unknown {
			t.Errorf("a portal beside an unreadable connection is %q, want %q", got, Unknown)
		}
	}

	failing := func(func(windows.GUID, reading)) (bool, error) { return false, errManagerUnavailable }
	if taken := snapshotOf(failing, luidOf); taken != nil {
		t.Errorf("a failed enumerator answered %+v", taken)
	}
}

func TestAnAdapterTheMachineCouldNotNameIsNeitherOutsideTheTunnelNorAWholeAnswer(t *testing.T) {
	ethernet := connectionRead{adapter: windows.GUID{Data1: 7}, answered: reading{mask: connectivityIPv4Internet}}
	unnamed := connectionRead{adapter: windows.GUID{Data1: 1}, answered: reading{mask: connectivityIPv4Internet}}
	luidOf := func(adapter *windows.GUID) (winipcfg.LUID, error) {
		if adapter.Data1 == 1 {
			return 0, windows.ERROR_GEN_FAILURE
		}
		return winipcfg.LUID(adapter.Data1), nil
	}

	alone := snapshotOf(connectionsOf(unnamed), luidOf)
	if got := alone.connectivity(1).state(); got != Unknown {
		t.Errorf("an unnamed adapter that may be the tunnel alone is %q, want %q", got, Unknown)
	}
	if got := alone.connectivity(0).state(); got != Validated {
		t.Errorf("an unnamed adapter with nothing excluded is %q, want %q", got, Validated)
	}

	beside := snapshotOf(connectionsOf(unnamed, ethernet), luidOf)
	if got := beside.connectivity(1).state(); got != Validated {
		t.Errorf("Ethernet with internet beside an unnamed adapter is %q, want %q", got, Validated)
	}
	if !beside.internet.byLUID[7].V4 {
		t.Errorf("the adapters reaching the internet were %+v, want Ethernet among them", beside.internet.byLUID)
	}
	if whole := beside.wholeInternet(); whole != nil {
		t.Errorf("a reading missing an adapter was whole: %v", whole)
	}
}

// useSnapshots stands [recent] in for the machine's NLM until the test ends.
func useSnapshots(t *testing.T, recent *recentState[*snapshot]) {
	saved := recentSnapshot
	recentSnapshot = recent
	t.Cleanup(func() { recentSnapshot = saved })
}

// Under a session the status poll, both internet watches and the gateways a
// network change ranks all ask within one moment, and NLM is walked once for them.
func TestTheStatusAndTheGatewaysShareOneWalk(t *testing.T) {
	tunnel := connectionRead{adapter: windows.GUID{Data1: 1}, answered: reading{mask: connectivityIPv4Internet}}
	wireless := connectionRead{adapter: windows.GUID{Data1: 9}, answered: reading{mask: 0x0010, flags: internetConnectivityWebHijack}}
	luidOf := func(adapter *windows.GUID) (winipcfg.LUID, error) { return winipcfg.LUID(adapter.Data1), nil }
	walks := 0
	moment := time.Unix(1, 0)
	useSnapshots(t, &recentState[*snapshot]{
		ask: func(context.Context, uint64) *snapshot {
			walks++
			return snapshotOf(connectionsOf(tunnel, wireless), luidOf)
		},
		now:   func() time.Time { return moment },
		limit: time.Minute,
	})

	if got := Query(1); got != Portal {
		t.Errorf("Query() without the tunnel = %q, want %q", got, Portal)
	}
	if got := Query(0); got != Validated {
		t.Errorf("Query() through the tunnel too = %q, want %q", got, Validated)
	}
	if got := Internet(); len(got) != 1 || !got[1].V4 {
		t.Errorf("Internet() = %v, want the tunnel's adapter alone", got)
	}
	Internet()
	if walks != 1 {
		t.Fatalf("one moment walked NLM %d times, want once", walks)
	}

	moment = moment.Add(answerStands)
	Internet()
	Query(1)
	if walks != 2 {
		t.Fatalf("a stale moment walked NLM %d times in all, want twice", walks)
	}
}

// Needs the machine online, skipped under -short as the gate runs.
func TestQueryAnswersValidated(t *testing.T) {
	if testing.Short() {
		t.Skip("this one asks the machine whether it has internet")
	}
	if got := Query(0); got != Validated {
		t.Fatalf("Query(0) = %q, want %q on a machine with internet", got, Validated)
	}
}

// Twice: a leaked apartment initialization shows only on the second call. Walks
// NLM directly because [Query] caches.
func TestConnectivityRepeats(t *testing.T) {
	first := snapshotOf(eachConnection, winipcfg.LUIDFromGUID)
	if first == nil {
		t.Fatal("snapshotOf() named no answer")
	}
	second := snapshotOf(eachConnection, winipcfg.LUIDFromGUID)
	if second == nil {
		t.Fatal("snapshotOf() named no answer on the second call")
	}
	if first.connectivity(0) != second.connectivity(0) {
		t.Fatalf("connectivity() = %+v then %+v, want the same answer", first.connectivity(0), second.connectivity(0))
	}
}

// readings answers [answers] in turn, then the last of them forever.
func readings(answers ...map[uint64]Reach) func() map[uint64]Reach {
	var mutex sync.Mutex
	return func() map[uint64]Reach {
		mutex.Lock()
		defer mutex.Unlock()
		answer := answers[0]
		if len(answers) > 1 {
			answers = answers[1:]
		}
		return answer
	}
}

// fakeClock lets a test end each period the poll waits on.
type fakeClock struct {
	test    testing.TB
	waiting chan struct{}
	fire    chan time.Time
}

func newFakeClock(t testing.TB) *fakeClock {
	return &fakeClock{test: t, waiting: make(chan struct{}, 1), fire: make(chan time.Time)}
}

// polling returns once the poll waits on its period.
func (c *fakeClock) polling() {
	c.test.Helper()
	within.Receive(c.test, c.waiting, "the poll to wait on its period")
}

func (c *fakeClock) after(time.Duration) <-chan time.Time {
	c.waiting <- struct{}{}
	return c.fire
}

// elapse returns once the poll the period ends has told every watcher.
func (c *fakeClock) elapse() {
	c.test.Helper()
	within.Send(c.test, c.fire, time.Time{}, "the poll to take the end of its period")
	c.polling()
}

func watchersOn(clock *fakeClock, read func() map[uint64]Reach) *internetWatchers {
	return &internetWatchers{read: read, after: clock.after, every: internetEvery}
}

func TestOnlyAnotherAdapterReachingTheInternetIsAChange(t *testing.T) {
	ethernet := map[uint64]Reach{7: {V4: true}}
	wireless := map[uint64]Reach{9: {V4: true}}
	clock := newFakeClock(t)
	watchers := watchersOn(clock, readings(ethernet, ethernet, nil, ethernet, wireless, wireless))
	changes := 0
	stop := watchers.watch(func() { changes++ })
	clock.polling()
	for range 5 {
		clock.elapse()
	}
	stop()

	if changes != 1 {
		t.Fatalf("heard %d changes, want the one move to Wi-Fi and no unanswered reading", changes)
	}
}

func TestWatchersShareOneWalkAPeriod(t *testing.T) {
	ethernet := map[uint64]Reach{7: {V4: true}}
	var walks atomic.Int32
	clock := newFakeClock(t)
	watchers := watchersOn(clock, func() map[uint64]Reach { walks.Add(1); return ethernet })
	stopRoutes := watchers.watch(func() {})
	clock.polling()
	stopNetwork := watchers.watch(func() {})
	defer stopNetwork()
	defer stopRoutes()
	subscribed := walks.Load()

	for range 3 {
		clock.elapse()
	}
	if got := walks.Load() - subscribed; got != 3 {
		t.Fatalf("two watchers walked NLM %d times in three periods, want three", got)
	}
}

func TestEachWatcherHearsAChangeFromWhatItSaw(t *testing.T) {
	ethernet := map[uint64]Reach{7: {V4: true}}
	wireless := map[uint64]Reach{9: {V4: true}}
	var mutex sync.Mutex
	answer := ethernet
	clock := newFakeClock(t)
	watchers := watchersOn(clock, func() map[uint64]Reach {
		mutex.Lock()
		defer mutex.Unlock()
		return answer
	})
	answers := func(now map[uint64]Reach) {
		mutex.Lock()
		answer = now
		mutex.Unlock()
	}
	var routes, network int
	stopRoutes := watchers.watch(func() { routes++ })
	defer stopRoutes()
	clock.polling()
	answers(nil)
	stopNetwork := watchers.watch(func() { network++ })
	defer stopNetwork()

	answers(ethernet)
	clock.elapse()
	if routes != 0 || network != 1 {
		t.Fatalf("after the first answer heard %d and %d changes, want 0 and the late watcher's first", routes, network)
	}
	answers(wireless)
	clock.elapse()
	if routes != 1 || network != 2 {
		t.Fatalf("after the move to Wi-Fi heard %d and %d changes, want 1 and 2", routes, network)
	}
}

func TestTheLastWatcherGoneStopsThePoll(t *testing.T) {
	clock := newFakeClock(t)
	watchers := watchersOn(clock, readings(map[uint64]Reach{7: {V4: true}}))
	stopRoutes := watchers.watch(func() {})
	clock.polling()
	stopNetwork := watchers.watch(func() {})

	stopRoutes()
	clock.elapse()
	stopNetwork()
	select {
	case clock.fire <- time.Time{}:
		t.Fatal("the poll outlived its last watcher")
	default:
	}

	stop := watchers.watch(func() {})
	defer stop()
	select {
	case <-clock.waiting:
	case <-time.After(2 * time.Second):
		t.Fatal("a watcher after the last one gone started no poll")
	}
}

// Needs the machine online, skipped under -short as the gate runs.
func TestEveryAdapterReachingTheInternetIsAnInterfaceOfTheMachine(t *testing.T) {
	if testing.Short() {
		t.Skip("this one asks the machine whether it has internet")
	}
	internet := Internet()
	if len(internet) == 0 {
		t.Fatal("Internet() named no adapter on a machine with internet")
	}
	for luid := range internet {
		if _, err := winipcfg.LUID(luid).Interface(); err != nil {
			t.Errorf("%#x is no interface of this machine: %v", luid, err)
		}
	}
}

type slotCheck struct {
	method string
	got    uintptr
	want   uintptr
}

func slotOf(offset uintptr) uintptr { return offset / unsafe.Sizeof(uintptr(0)) }

// dispatchSlots checks the seven slots every IDispatch-derived interface opens with.
func dispatchSlots(name string, offsets [7]uintptr) []slotCheck {
	methods := [7]string{"QueryInterface", "AddRef", "Release",
		"GetTypeInfoCount", "GetTypeInfo", "GetIDsOfNames", "Invoke"}
	checks := make([]slotCheck, 0, len(methods))
	for index, method := range methods {
		checks = append(checks, slotCheck{name + "::" + method, slotOf(offsets[index]), uintptr(index)})
	}
	return checks
}

// Slot numbers as netlistmgr.h and ocidl.h declare them, so every named slot is
// checked rather than only the ones called.
func TestTheVtablesMatchTheWindowsDeclarations(t *testing.T) {
	var list networkListManagerVtbl
	var enum enumNetworkConnectionsVtbl
	var connection networkConnectionVtbl
	var base unknownVtbl
	var bag propertyBagVtbl

	checks := []slotCheck{
		{"INetworkListManager::GetNetworks", slotOf(unsafe.Offsetof(list.getNetworks)), 7},
		{"INetworkListManager::GetNetwork", slotOf(unsafe.Offsetof(list.getNetwork)), 8},
		{"INetworkListManager::GetNetworkConnections", slotOf(unsafe.Offsetof(list.getNetworkConnections)), 9},
		{"IEnumNetworkConnections::get__NewEnum", slotOf(unsafe.Offsetof(enum.newEnum)), 7},
		{"IEnumNetworkConnections::Next", slotOf(unsafe.Offsetof(enum.next)), 8},
		{"INetworkConnection::GetNetwork", slotOf(unsafe.Offsetof(connection.getNetwork)), 7},
		{"INetworkConnection::get_IsConnectedToInternet", slotOf(unsafe.Offsetof(connection.isConnectedToInternet)), 8},
		{"INetworkConnection::get_IsConnected", slotOf(unsafe.Offsetof(connection.isConnected)), 9},
		{"INetworkConnection::GetConnectivity", slotOf(unsafe.Offsetof(connection.getConnectivity)), 10},
		{"INetworkConnection::GetConnectionId", slotOf(unsafe.Offsetof(connection.getConnectionID)), 11},
		{"INetworkConnection::GetAdapterId", slotOf(unsafe.Offsetof(connection.getAdapterID)), 12},
		{"IUnknown::QueryInterface", slotOf(unsafe.Offsetof(base.queryInterface)), 0},
		{"IUnknown::AddRef", slotOf(unsafe.Offsetof(base.addRef)), 1},
		{"IUnknown::Release", slotOf(unsafe.Offsetof(base.release)), 2},
		{"IPropertyBag::QueryInterface", slotOf(unsafe.Offsetof(bag.queryInterface)), 0},
		{"IPropertyBag::AddRef", slotOf(unsafe.Offsetof(bag.addRef)), 1},
		{"IPropertyBag::Release", slotOf(unsafe.Offsetof(bag.release)), 2},
		{"IPropertyBag::Read", slotOf(unsafe.Offsetof(bag.read)), 3},
		{"IPropertyBag::Write", slotOf(unsafe.Offsetof(bag.write)), 4},
	}
	checks = append(checks, dispatchSlots("INetworkListManager", [7]uintptr{
		unsafe.Offsetof(list.queryInterface), unsafe.Offsetof(list.addRef),
		unsafe.Offsetof(list.release), unsafe.Offsetof(list.getTypeInfoCount),
		unsafe.Offsetof(list.getTypeInfo), unsafe.Offsetof(list.getIDsOfNames),
		unsafe.Offsetof(list.invoke),
	})...)
	checks = append(checks, dispatchSlots("IEnumNetworkConnections", [7]uintptr{
		unsafe.Offsetof(enum.queryInterface), unsafe.Offsetof(enum.addRef),
		unsafe.Offsetof(enum.release), unsafe.Offsetof(enum.getTypeInfoCount),
		unsafe.Offsetof(enum.getTypeInfo), unsafe.Offsetof(enum.getIDsOfNames),
		unsafe.Offsetof(enum.invoke),
	})...)
	checks = append(checks, dispatchSlots("INetworkConnection", [7]uintptr{
		unsafe.Offsetof(connection.queryInterface), unsafe.Offsetof(connection.addRef),
		unsafe.Offsetof(connection.release), unsafe.Offsetof(connection.getTypeInfoCount),
		unsafe.Offsetof(connection.getTypeInfo), unsafe.Offsetof(connection.getIDsOfNames),
		unsafe.Offsetof(connection.invoke),
	})...)

	for _, check := range checks {
		if check.got != check.want {
			t.Errorf("%s sits in slot %d, want %d", check.method, check.got, check.want)
		}
	}
}
