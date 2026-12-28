package awgtunnel

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"

	"verqis-service/internal/netstate"
	"verqis-service/internal/within"
)

type flakyBinder struct {
	refusals int
	binds    int
}

func (b *flakyBinder) bind() error {
	b.binds++
	if b.binds <= b.refusals {
		return errors.New("the socket is being reopened")
	}
	return nil
}

func (b *flakyBinder) BindSocketToInterface4(uint32, bool) error { return b.bind() }
func (b *flakyBinder) BindSocketToInterface6(uint32, bool) error { return b.bind() }

func TestARefusedBindIsMadeAgainOnTheSameRoute(t *testing.T) {
	binder := &flakyBinder{refusals: 1}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)

	if err := bindSocketRoute(systemRows, windows.AF_INET, binder, 0, &lastLUID, &lastIndex, false); err == nil {
		t.Fatal("the refusal was not reported")
	}
	if err := bindSocketRoute(systemRows, windows.AF_INET, binder, 0, &lastLUID, &lastIndex, false); err != nil {
		t.Fatal(err)
	}
	if err := bindSocketRoute(systemRows, windows.AF_INET, binder, 0, &lastLUID, &lastIndex, false); err != nil {
		t.Fatal(err)
	}
	if binder.binds != 2 {
		t.Errorf("bound %d times, want the refused bind and its one repeat", binder.binds)
	}
}

// The socket was reopened on the refused uplink, which the bind remembers.
func TestTheUplinkGoneBackToAfterARefusedBindIsAskedForAgain(t *testing.T) {
	up := []winipcfg.LUID{7}
	rows := rowsOf(nil, 0, new(bool))
	rows.routes = func(family winipcfg.AddressFamily) ([]winipcfg.MibIPforwardRow2, error) {
		return rowsOf(up, 0, new(bool)).routes(family)
	}
	binder := &flakyBinder{}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)
	pass := func() error {
		return bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, false)
	}
	if err := pass(); err != nil {
		t.Fatal(err)
	}

	up, binder.refusals = []winipcfg.LUID{9}, 2
	if err := pass(); err == nil {
		t.Fatal("the refusal was not reported")
	}
	up = []winipcfg.LUID{7}
	if err := pass(); err != nil {
		t.Fatal(err)
	}

	if binder.binds != 3 {
		t.Errorf("bound %d times, want the uplink before the refusal bound once more", binder.binds)
	}
}

func TestAFailedPassIsTriedAgainWithoutAnotherEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var passes atomic.Int32
		done := make(chan struct{})
		m := newRouteMonitor(func() error {
			if passes.Add(1) == 1 {
				return errors.New("the socket is being reopened")
			}
			close(done)
			return nil
		})
		defer m.Close()

		m.bump()
		select {
		case <-done:
		case <-time.After(retryFirst + 2*time.Second):
			t.Fatalf("%d passes and no repeat", passes.Load())
		}
	})
}

func TestClosingWaitsForThePassUnderWayAndEndsTheTimer(t *testing.T) {
	var passes atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	m := newRouteMonitor(func() error {
		if passes.Add(1) == 1 {
			close(started)
			<-release
		}
		return nil
	})
	go m.fire()
	within.Receive(t, started, "the first pass starting")

	closed := make(chan struct{})
	go func() {
		m.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("closed while its pass was still writing")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	within.Receive(t, closed, "the close ending")

	m.bump()
	m.fire()
	time.Sleep(2 * burstQuiet)
	if passes.Load() != 1 {
		t.Errorf("%d passes, want none after the close", passes.Load())
	}
}

func TestAPendingPassDoesNotLandAfterTheClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var passes atomic.Int32
		m := newRouteMonitor(func() error {
			passes.Add(1)
			return nil
		})
		m.bump()
		m.Close()

		time.Sleep(2 * burstQuiet)
		if passes.Load() != 0 {
			t.Errorf("%d passes landed after the close", passes.Load())
		}
	})
}

// rowsOf reads one default route per LUID in [up], each interface up, and
// fails reading the interface of [unread] while it holds.
func rowsOf(up []winipcfg.LUID, unread winipcfg.LUID, failing *bool) uplinkRows {
	return uplinkRows{
		routes: func(winipcfg.AddressFamily) ([]winipcfg.MibIPforwardRow2, error) {
			routes := make([]winipcfg.MibIPforwardRow2, 0, len(up))
			for _, luid := range up {
				routes = append(routes, winipcfg.MibIPforwardRow2{InterfaceLUID: luid, InterfaceIndex: uint32(luid), Metric: 10})
			}
			return routes, nil
		},
		link: func(luid winipcfg.LUID) (*winipcfg.MibIfRow2, error) {
			if luid == unread && *failing {
				return nil, windows.ERROR_GEN_FAILURE
			}
			return &winipcfg.MibIfRow2{OperStatus: winipcfg.IfOperStatusUp}, nil
		},
		ipInterface: func(winipcfg.LUID, winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
			return &winipcfg.MibIPInterfaceRow{}, nil
		},
		internet: func() map[uint64]netstate.Reach { return nil },
	}
}

type recordingBinder struct{ binds []string }

func (b *recordingBinder) BindSocketToInterface4(index uint32, blackhole bool) error {
	b.binds = append(b.binds, fmt.Sprintf("%d blackhole=%v", index, blackhole))
	return nil
}

func (b *recordingBinder) BindSocketToInterface6(index uint32, blackhole bool) error {
	return b.BindSocketToInterface4(index, blackhole)
}

func TestAnUplinkThatMovedWhileTheMonitorSubscribedIsFollowed(t *testing.T) {
	up := []winipcfg.LUID{7}
	rows := rowsOf(nil, 0, new(bool))
	rows.routes = func(family winipcfg.AddressFamily) ([]winipcfg.MibIPforwardRow2, error) {
		return rowsOf(up, 0, new(bool)).routes(family)
	}
	binder := &recordingBinder{}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)
	pass := func() error {
		return bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true)
	}
	if err := pass(); err != nil {
		t.Fatal(err)
	}
	m := newRouteMonitor(pass)
	defer m.Close()

	if err := m.watch(func() error {
		up = []winipcfg.LUID{9}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(binder.binds, []string{"7 blackhole=false", "9 blackhole=false"}) {
		t.Errorf("bound %q, want the uplink of before the subscriptions and then the one after", binder.binds)
	}
}

func TestAnUplinkThatCouldNotBeReadIsNotTakenForNone(t *testing.T) {
	failing := true
	rows := rowsOf([]winipcfg.LUID{7}, 7, &failing)
	binder := &recordingBinder{}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)

	if err := bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true); err == nil {
		t.Fatal("a pass that could not read its only uplink was taken as done")
	}
	failing = false
	if err := bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true); err != nil {
		t.Fatal(err)
	}

	if len(binder.binds) != 1 || binder.binds[0] != "7 blackhole=false" {
		t.Errorf("bound %q, want only the uplink once it was read", binder.binds)
	}
}

func TestAnUplinkThatCouldNotBeReadBesideAnotherHasThePassRepeated(t *testing.T) {
	failing := true
	rows := rowsOf([]winipcfg.LUID{7, 9}, 9, &failing)
	binder := &recordingBinder{}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)

	if err := bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true); err == nil {
		t.Fatal("a pass that could not read one uplink was taken as done")
	}

	if len(binder.binds) != 1 || binder.binds[0] != "7 blackhole=false" {
		t.Errorf("bound %q, want the uplink that was read", binder.binds)
	}
}

func TestAnInterfaceGoneSinceTheRouteWasReadIsNoUplink(t *testing.T) {
	rows := rowsOf([]winipcfg.LUID{7}, 0, new(bool))
	rows.link = func(winipcfg.LUID) (*winipcfg.MibIfRow2, error) { return nil, windows.ERROR_NOT_FOUND }
	binder := &recordingBinder{}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)

	if err := bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true); err != nil {
		t.Fatal(err)
	}

	if len(binder.binds) != 1 || binder.binds[0] != "0 blackhole=true" {
		t.Errorf("bound %q, want the blackhole with no uplink left", binder.binds)
	}
}

func TestTheSocketIsBoundToTheUplinkReachingTheInternetOverACheaperOne(t *testing.T) {
	rows := rowsOf([]winipcfg.LUID{7, 9}, 0, new(bool))
	rows.ipInterface = func(luid winipcfg.LUID, _ winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
		return &winipcfg.MibIPInterfaceRow{Metric: map[winipcfg.LUID]uint32{7: 25, 9: 35}[luid]}, nil
	}
	var internet map[uint64]netstate.Reach
	rows.internet = func() map[uint64]netstate.Reach { return internet }
	binder := &recordingBinder{}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)

	if err := bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true); err != nil {
		t.Fatal(err)
	}
	internet = map[uint64]netstate.Reach{9: {V4: true}}
	if err := bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true); err != nil {
		t.Fatal(err)
	}

	if len(binder.binds) != 2 || binder.binds[0] != "7 blackhole=false" || binder.binds[1] != "9 blackhole=false" {
		t.Errorf("bound %q, want the cheaper uplink until NLM saw the internet through the other", binder.binds)
	}
}

// PPPoE beside the provider's local network: the interface metric alone would
// take Ethernet, the metric Windows routes by takes PPP.
func TestTheSocketIsBoundByTheRouteAndInterfaceMetricsAdded(t *testing.T) {
	rows := rowsOf(nil, 0, new(bool))
	rows.routes = func(winipcfg.AddressFamily) ([]winipcfg.MibIPforwardRow2, error) {
		return []winipcfg.MibIPforwardRow2{
			{InterfaceLUID: 7, InterfaceIndex: 7, Metric: 256},
			{InterfaceLUID: 23, InterfaceIndex: 23, Metric: 1},
		}, nil
	}
	rows.ipInterface = func(luid winipcfg.LUID, _ winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
		return &winipcfg.MibIPInterfaceRow{Metric: map[winipcfg.LUID]uint32{7: 5, 23: 50}[luid]}, nil
	}
	binder := &recordingBinder{}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)

	if err := bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(binder.binds, []string{"23 blackhole=false"}) {
		t.Errorf("bound %q, want PPP at 1+50 over Ethernet at 256+5", binder.binds)
	}
}

func TestTheUplinkIsHeldWhileEitherOfItsRowsWouldNotRead(t *testing.T) {
	for _, row := range []string{"link", "ip interface"} {
		failing := ""
		rows := rowsOf([]winipcfg.LUID{7, 9}, 0, new(bool))
		rows.link = func(luid winipcfg.LUID) (*winipcfg.MibIfRow2, error) {
			if luid == 9 && failing == "link" {
				return nil, windows.ERROR_GEN_FAILURE
			}
			return &winipcfg.MibIfRow2{OperStatus: winipcfg.IfOperStatusUp}, nil
		}
		rows.ipInterface = func(luid winipcfg.LUID, _ winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
			if luid == 9 && failing == "ip interface" {
				return nil, windows.ERROR_GEN_FAILURE
			}
			return &winipcfg.MibIPInterfaceRow{Metric: map[winipcfg.LUID]uint32{7: 25, 9: 35}[luid]}, nil
		}
		internet := map[uint64]netstate.Reach{9: {V4: true}}
		rows.internet = func() map[uint64]netstate.Reach { return internet }
		lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)
		pass := func() error {
			return bindSocketRoute(rows, windows.AF_INET, &recordingBinder{}, 1, &lastLUID, &lastIndex, true)
		}
		if err := pass(); err != nil {
			t.Fatal(err)
		}

		internet, failing = nil, row
		if err := pass(); err == nil {
			t.Errorf("%s: a pass that could not read the uplink was taken as done", row)
		}
		held := []winipcfg.LUID{lastLUID}
		failing = ""
		if err := pass(); err != nil {
			t.Fatal(err)
		}

		if held = append(held, lastLUID); !slices.Equal(held, []winipcfg.LUID{9, 9}) {
			t.Errorf("%s: bound to %v while it would not read and after, want the uplink held", row, held)
		}
	}
}

func TestTheUplinkIsHeldWhileNLMSeesTheInternetThroughNone(t *testing.T) {
	rows := rowsOf([]winipcfg.LUID{7, 9}, 0, new(bool))
	rows.ipInterface = func(luid winipcfg.LUID, _ winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
		return &winipcfg.MibIPInterfaceRow{Metric: map[winipcfg.LUID]uint32{7: 25, 9: 35}[luid]}, nil
	}
	wirelessUp := true
	rows.link = func(luid winipcfg.LUID) (*winipcfg.MibIfRow2, error) {
		if luid == 9 && !wirelessUp {
			return &winipcfg.MibIfRow2{OperStatus: winipcfg.IfOperStatusDown}, nil
		}
		return &winipcfg.MibIfRow2{OperStatus: winipcfg.IfOperStatusUp}, nil
	}
	var internet map[uint64]netstate.Reach
	rows.internet = func() map[uint64]netstate.Reach { return internet }
	binder := &recordingBinder{}
	lastLUID, lastIndex := winipcfg.LUID(0), ^uint32(0)
	var held []winipcfg.LUID
	pass := func(reach map[uint64]netstate.Reach) {
		t.Helper()
		internet = reach
		if err := bindSocketRoute(rows, windows.AF_INET, binder, 1, &lastLUID, &lastIndex, true); err != nil {
			t.Fatal(err)
		}
		held = append(held, lastLUID)
	}

	pass(map[uint64]netstate.Reach{9: {V4: true}})
	pass(map[uint64]netstate.Reach{})
	pass(nil)
	pass(map[uint64]netstate.Reach{7: {V4: true}})
	pass(map[uint64]netstate.Reach{})
	pass(map[uint64]netstate.Reach{9: {V4: true}})
	wirelessUp = false
	pass(map[uint64]netstate.Reach{})

	want := []winipcfg.LUID{9, 9, 9, 7, 7, 9, 7}
	if !slices.Equal(held, want) {
		t.Errorf("bound to %v, want %v: held with no internet seen, moved to where it alone is seen or off an uplink gone down", held, want)
	}
}
