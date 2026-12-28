package tunnel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"verqis-service/internal/route"
)

// pinnableBind remembers the interface each opening of its sockets was
// pinned to, as a reopened WinRingBind forgets it.
type pinnableBind struct {
	conn.Bind
	open bool
	// refusals4 and refusals6 are how many pinnings of each socket are refused before one goes through.
	refusals4 int
	refusals6 int
	silent4   bool
	pinned    []uint32
	pinned6   []uint32
}

func (b *pinnableBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.open = true
	return nil, 51820, nil
}

func (b *pinnableBind) Close() error {
	b.open = false
	return nil
}

func (b *pinnableBind) BindSocketToInterface4(index uint32, blackhole bool) error {
	if b.refusals4 > 0 {
		b.refusals4--
		return errors.New("the socket would not be pinned")
	}
	if b.open {
		b.pinned, b.silent4 = append(b.pinned, index), blackhole
	}
	return nil
}

func (b *pinnableBind) BindSocketToInterface6(index uint32, _ bool) error {
	if b.refusals6 > 0 {
		b.refusals6--
		return errors.New("the socket would not be pinned")
	}
	if b.open {
		b.pinned6 = append(b.pinned6, index)
	}
	return nil
}

// An IPv4 first hop in front of an IPv6 server leaves by the IPv4 uplink, at
// its start and after the network moves.
func TestAFirstHopFollowsTheUplinkOfItsOwnServer(t *testing.T) {
	server := netip.MustParseAddr("203.0.113.20")
	home := route.Physical{
		V4: route.Gateway{LUID: 1, Index: 4},
		V6: route.Gateway{LUID: 2, Index: 6},
	}
	inner := &pinnableBind{}
	hop := &wireGuardHop{bind: newUplinkBind(inner, uplinkTowards(home, server), server), server: server}
	if _, _, err := hop.bind.Open(0); err != nil {
		t.Fatal(err)
	}

	if err := hop.Rebind(route.Physical{V4: route.Gateway{LUID: 3, Index: 9}}); err != nil {
		t.Fatal(err)
	}
	if want := []uint32{4, 9}; !slices.Equal(inner.pinned, want) {
		t.Errorf("pinned to %v, want %v", inner.pinned, want)
	}
}

// Another VPN holding the first hop's server carries its sockets, as the core's
// own dials are carried.
func TestAFirstHopLeavesByANarrowerRouteHoldingItsServer(t *testing.T) {
	server := netip.MustParseAddr("100.68.3.4")
	home := route.Physical{
		V4: route.Gateway{LUID: 1, Index: 4},
		Routes: []route.ForeignRoute{{
			Prefix: netip.MustParsePrefix("100.68.0.0/16"),
			Way:    route.Way{LUID: 55, NextHop: netip.IPv4Unspecified()},
			Index:  21,
		}},
	}

	if got := uplinkTowards(home, server); got != 21 {
		t.Errorf("pinned to %d, want the other VPN's 21", got)
	}
	if got := uplinkTowards(home, netip.MustParseAddr("2001:db8::7")); got != 4 {
		t.Errorf("a server of a family with no uplink pinned to %d, want the IPv4 uplink", got)
	}
}

func TestAFirstHopsSocketsArePinnedAgainWhenTheyReopen(t *testing.T) {
	inner := &pinnableBind{}
	bind := newUplinkBind(inner, 7, netip.MustParseAddr("203.0.113.20"))

	for range 2 {
		if _, _, err := bind.Open(0); err != nil {
			t.Fatal(err)
		}
		_ = bind.Close()
	}
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := bind.Rebind(9); err != nil {
		t.Fatal(err)
	}

	if want := []uint32{7, 7, 7, 9}; !slices.Equal(inner.pinned, want) {
		t.Errorf("pinned to %v, want %v", inner.pinned, want)
	}
}

func TestAFirstHopWithNoUplinkIsPinnedNowhere(t *testing.T) {
	inner := &pinnableBind{}
	if _, _, err := newUplinkBind(inner, 0, netip.MustParseAddr("203.0.113.20")).Open(0); err != nil {
		t.Fatal(err)
	}
	if len(inner.pinned) != 0 {
		t.Errorf("pinned to %v", inner.pinned)
	}
}

func TestTheTunnelServicesWatcherMovesAFirstHopOneFamilyAtATime(t *testing.T) {
	inner := &pinnableBind{}
	bind := newUplinkBind(inner, 7, netip.MustParseAddr("203.0.113.20"))
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}

	if err := bind.BindSocketToInterface6(12, false); err != nil {
		t.Fatal(err)
	}
	_ = bind.Close()
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}

	if want := []uint32{7, 7}; !slices.Equal(inner.pinned, want) {
		t.Errorf("IPv4 pinned to %v, want %v", inner.pinned, want)
	}
	if want := []uint32{12, 12}; !slices.Equal(inner.pinned6, want) {
		t.Errorf("IPv6 pinned to %v, want %v", inner.pinned6, want)
	}
}

// The watcher takes an interface for pinned once the call for its own family
// went through, so a refusal has to reach it past a family that took its own.
func TestARefusedPinningIsToldWhateverTheOtherFamilyTook(t *testing.T) {
	inner := &pinnableBind{}
	bind := newUplinkBind(inner, 7, netip.MustParseAddr("203.0.113.20"))
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := bind.BindSocketToInterface6(12, false); err != nil {
		t.Fatal(err)
	}

	inner.refusals4 = 1
	if err := bind.BindSocketToInterface4(9, false); err == nil {
		t.Error("a refused pinning of the IPv4 socket was taken as done")
	}
	if err := bind.BindSocketToInterface4(9, false); err != nil {
		t.Fatal(err)
	}
	if want := []uint32{7, 9}; !slices.Equal(inner.pinned, want) {
		t.Errorf("IPv4 pinned to %v, want %v", inner.pinned, want)
	}

	_ = bind.Close()
	inner.refusals4 = 1
	if _, _, err := bind.Open(0); err == nil || inner.open {
		t.Errorf("sockets opened with IPv4 unpinned: %v, left open: %v", err, inner.open)
	}
}

func TestAHopThatWouldNotBePinnedDoesNotTakeTheWatcher(t *testing.T) {
	running, next := &pinnableBind{open: true}, &pinnableBind{open: true, refusals4: 1}
	pin := newSwitchPin(running)
	if err := pin.BindSocketToInterface4(7, false); err != nil {
		t.Fatal(err)
	}

	if _, err := pin.swap(next, netip.MustParseAddr("203.0.113.20")); err == nil {
		t.Error("a hop that would not be pinned was taken")
	}
	if err := pin.BindSocketToInterface4(9, false); err != nil {
		t.Fatal(err)
	}

	if want := []uint32{7, 9}; !slices.Equal(running.pinned, want) || len(next.pinned) != 0 {
		t.Errorf("the running hop pinned to %v and the refused one to %v, want %v and nothing", running.pinned, next.pinned, want)
	}
}

// pinnedOver pins both families of a hop to [server] with no sockets open yet,
// IPv4 to 7 and IPv6 to 12, and hands out the retry it asks for.
func pinnedOver(t *testing.T, inner *pinnableBind, server netip.Addr) (bind *uplinkBind, again *func()) {
	t.Helper()
	bind, again = newUplinkBind(inner, 0, server), new(func())
	bind.retry.Schedule = func(_ time.Duration, attempt func()) { *again = attempt }
	if err := errors.Join(bind.BindSocketToInterface4(7, false), bind.BindSocketToInterface6(12, false)); err != nil {
		t.Fatal(err)
	}
	return bind, again
}

func TestAHopOpensPastARefusalOfTheFamilyItsServerDoesNotUse(t *testing.T) {
	for _, test := range []struct {
		server string
		inner  *pinnableBind
	}{
		{"203.0.113.20", &pinnableBind{refusals6: 2}},
		{"2001:db8::7", &pinnableBind{refusals4: 2}},
	} {
		t.Run(test.server, func(t *testing.T) {
			bind, again := pinnedOver(t, test.inner, netip.MustParseAddr(test.server))

			if _, _, err := bind.Open(0); err != nil || !test.inner.open {
				t.Fatalf("the sockets did not open: %v", err)
			}
			for range 2 {
				if *again == nil {
					t.Fatal("the refused family is remembered as pinned")
				}
				attempt := *again
				*again = nil
				attempt()
			}

			if *again != nil || !slices.Equal(test.inner.pinned, []uint32{7}) || !slices.Equal(test.inner.pinned6, []uint32{12}) {
				t.Errorf("pinned to %v and %v, want each family once", test.inner.pinned, test.inner.pinned6)
			}
		})
	}
}

func TestAHopDoesNotOpenWhereItsServersFamilyIsRefused(t *testing.T) {
	for server, inner := range map[string]*pinnableBind{
		"203.0.113.20": {refusals4: 1},
		"2001:db8::7":  {refusals6: 1},
	} {
		bind, _ := pinnedOver(t, inner, netip.MustParseAddr(server))

		if _, _, err := bind.Open(0); err == nil || inner.open {
			t.Errorf("%s: opened with %v, left open %v", server, err, inner.open)
		}
	}
}

func TestTheWayStraightIsSilentWhileItsSocketIsNotPinned(t *testing.T) {
	inner := &pinnableBind{refusals4: 1}
	bind, again := pinnedOver(t, inner, netip.Addr{})

	if _, _, err := bind.Open(0); err != nil || !inner.silent4 || *again == nil {
		t.Fatalf("opened with %v, silent %v; want the refused family silent and owed", err, inner.silent4)
	}
	(*again)()

	if inner.silent4 || !slices.Equal(inner.pinned, []uint32{0, 7}) {
		t.Errorf("pinned to %v, silent %v; want interface 7 and its packets let out", inner.pinned, inner.silent4)
	}

	stuck := &pinnableBind{refusals4: 2}
	bind, _ = pinnedOver(t, stuck, netip.Addr{})
	if _, _, err := bind.Open(0); err == nil || stuck.open {
		t.Errorf("opened with %v a socket neither pinned nor silent, left open %v", err, stuck.open)
	}
}

func TestARefusedSocketClosedSinceIsLeftAlone(t *testing.T) {
	inner := &pinnableBind{refusals6: 1}
	bind, again := pinnedOver(t, inner, netip.MustParseAddr("203.0.113.20"))
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}

	_ = bind.Close()
	inner.open = true
	(*again)()

	if len(inner.pinned6) != 0 {
		t.Errorf("a closed hop pinned to %v", inner.pinned6)
	}
}

func TestAHopIsTakenPastARefusalOfTheFamilyItsServerDoesNotUse(t *testing.T) {
	for _, test := range []struct {
		server string
		next   *pinnableBind
	}{
		{"203.0.113.20", &pinnableBind{refusals6: 1}},
		{"2001:db8::7", &pinnableBind{refusals4: 1}},
	} {
		t.Run(test.server, func(t *testing.T) {
			server := netip.MustParseAddr(test.server)
			hop := newUplinkBind(test.next, 0, server)
			var again func()
			hop.retry.Schedule = func(_ time.Duration, attempt func()) { again = attempt }
			if _, _, err := hop.Open(0); err != nil {
				t.Fatal(err)
			}
			running := &pinnableBind{open: true}
			pin := newSwitchPin(running)
			_ = pin.BindSocketToInterface4(7, false)
			_ = pin.BindSocketToInterface6(12, false)

			back, err := pin.swap(hop, server)
			if err != nil {
				t.Fatalf("the hop was not taken: %v", err)
			}
			if again == nil {
				t.Fatal("the refused family is remembered as pinned")
			}
			again()
			if !slices.Equal(test.next.pinned, []uint32{7}) || !slices.Equal(test.next.pinned6, []uint32{12}) {
				t.Errorf("pinned to %v and %v, want each family once", test.next.pinned, test.next.pinned6)
			}

			running.refusals4 = 1
			back()
			_ = pin.BindSocketToInterface4(9, false)
			if last := running.pinned[len(running.pinned)-1]; last != 9 {
				t.Errorf("the watcher pinned the running hop to %d after going back, want 9", last)
			}
		})
	}
}
