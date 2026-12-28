package dnsroute

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/route"
)

const (
	tunnelLUID     = 0x1234
	physicalV4LUID = 0x5678
	physicalV6LUID = 0x9abc
)

func physical() route.Physical {
	return route.Physical{
		V4: route.Gateway{LUID: physicalV4LUID, NextHop: netip.MustParseAddr("192.168.0.1")},
		V6: route.Gateway{LUID: physicalV6LUID, NextHop: netip.MustParseAddr("fe80::1")},
	}
}

func TestOnlyABypassLeavesByThePhysicalInterface(t *testing.T) {
	router := NewHostRouter(tunnelLUID, physical(), nil)
	destination := netip.MustParsePrefix("198.51.100.7/32")

	for direction, want := range map[Direction]winipcfg.LUID{
		DirectionBypass: physicalV4LUID,
		DirectionTunnel: tunnelLUID,
		DirectionBlock:  tunnelLUID,
		"":              tunnelLUID,
	} {
		luid, nextHop := router.targetFor(destination, direction)
		if luid != want {
			t.Errorf("%q went to %#x, want %#x", direction, luid, want)
		}
		if want == physicalV4LUID && nextHop != physical().V4.NextHop {
			t.Errorf("%q left by the physical interface with no gateway", direction)
		}
	}
}

func TestABypassTakesTheHopOfItsOwnFamily(t *testing.T) {
	router := NewHostRouter(tunnelLUID, physical(), nil)

	luid, nextHop := router.targetFor(
		netip.MustParsePrefix("2001:db8::7/128"), DirectionBypass,
	)

	if luid != physicalV6LUID {
		t.Errorf("left by %#x, want the interface of the second family", luid)
	}
	if nextHop != physical().V6.NextHop {
		t.Errorf("next hop %v, want the router of the second family", nextHop)
	}
}

func TestAFamilyWithNoWayOutIsRefusedRatherThanMisrouted(t *testing.T) {
	router := NewHostRouter(tunnelLUID, route.Physical{V4: physical().V4}, nil)

	destination := netip.MustParsePrefix("2001:db8::7/128")
	luid, _ := router.targetFor(destination, DirectionBypass)
	if luid != 0 {
		t.Fatalf("left by %#x with no way out of that family", luid)
	}
	if failed := router.Add([]Route{{Destination: destination, Direction: DirectionBypass}}); failed[destination] == nil {
		t.Error("a route was claimed to go in with nowhere to send it")
	}
}

func TestSetPhysicalMovesWhereTheNextRouteGoes(t *testing.T) {
	router := NewHostRouter(tunnelLUID, physical(), nil)

	moved := route.Gateway{LUID: 0xdead, NextHop: netip.MustParseAddr("10.0.0.1")}
	router.SetPhysical(route.Physical{V4: moved})

	luid, nextHop := router.targetFor(
		netip.MustParsePrefix("198.51.100.7/32"), DirectionBypass,
	)
	if luid != winipcfg.LUID(moved.LUID) || nextHop != moved.NextHop {
		t.Fatalf("went to %#x via %v, want the network the machine is on now",
			luid, nextHop)
	}
}

func TestARefusalIsNotRouted(t *testing.T) {
	router := NewHostRouter(tunnelLUID, physical(), nil)

	destination := netip.MustParsePrefix("198.51.100.7/32")
	failed := router.Add([]Route{{Destination: destination, Direction: DirectionBlock}})
	if failed[destination] == nil {
		t.Error("a refused address was accepted as a route")
	}
}

func TestABypassToAHostAnotherVPNCarriesLeavesByThatVPN(t *testing.T) {
	withVPN := physical()
	withVPN.Routes = []route.ForeignRoute{{
		Prefix: netip.MustParsePrefix("100.68.0.0/16"),
		Way:    route.Way{LUID: 0x55, NextHop: netip.IPv4Unspecified()},
	}}
	router := NewHostRouter(tunnelLUID, withVPN, nil)

	luid, nextHop := router.targetFor(netip.MustParsePrefix("100.68.3.4/32"), DirectionBypass)

	if luid != 0x55 || nextHop != netip.IPv4Unspecified() {
		t.Fatalf("went to %#x via %v, want the other VPN's adapter", luid, nextHop)
	}
}

func TestOnlyRoutesPastTheTunnelWhoseWayChangedMove(t *testing.T) {
	gateway := route.Way{LUID: physicalV4LUID, NextHop: netip.MustParseAddr("192.168.0.1")}
	vpn := route.Way{LUID: 0x55, NextHop: netip.IPv4Unspecified()}
	tunnel := route.Way{LUID: tunnelLUID, NextHop: netip.IPv4Unspecified()}
	carried := netip.MustParsePrefix("100.68.3.4/32")
	laid := map[netip.Prefix]route.Way{
		carried:                                gateway,
		netip.MustParsePrefix("5.8.9.10/32"):   gateway,
		netip.MustParsePrefix("100.68.3.5/32"): tunnel,
		netip.MustParsePrefix("2001:db8::7/128"): {
			LUID: physicalV6LUID, NextHop: netip.MustParseAddr("fe80::1"),
		},
	}
	withVPN := route.Physical{
		V4:     physical().V4,
		Routes: []route.ForeignRoute{{Prefix: netip.MustParsePrefix("100.68.0.0/16"), Way: vpn}},
	}

	moves := movesFor(laid, tunnelLUID, withVPN)

	if len(moves) != 1 {
		t.Fatalf("moves %v, want the bypass the VPN now carries alone", moves)
	}
	if moves[0].from.Destination != carried || wayOf(moves[0].from) != gateway || wayOf(moves[0].to) != vpn {
		t.Errorf("moved %v, want %v from the gateway to the VPN", moves[0], carried)
	}
}

// fakeLedger is the machine's table as the router sees it. Refuse names the
// routes its next lay turns down, and hold, when set, runs inside a lay.
type fakeLedger struct {
	table  map[route.HostRoute]bool
	refuse map[route.HostRoute]bool
	hold   func()
	// stuck routes refuse to come away until the test takes them out itself.
	stuck map[route.HostRoute]bool
}

func (l *fakeLedger) AddAll(routes []route.HostRoute, _ uint32) map[route.HostRoute]error {
	if hold := l.hold; hold != nil {
		l.hold = nil
		hold()
	}
	refused := map[route.HostRoute]error{}
	for _, host := range routes {
		if l.refuse[host] {
			delete(l.refuse, host)
			refused[host] = errors.New("the table is busy")
			continue
		}
		l.table[host] = true
	}
	return refused
}

func (l *fakeLedger) RemoveAll(routes []route.HostRoute) error {
	var failed error
	for _, host := range routes {
		if l.stuck[host] {
			failed = errors.New("the table is busy")
			continue
		}
		delete(l.table, host)
	}
	return failed
}

func (l *fakeLedger) Leaving(host route.HostRoute) bool { return l.stuck[host] && l.table[host] }

func routerOn(ledger *fakeLedger, physical route.Physical) *HostRouter {
	return &HostRouter{
		tunnel:   tunnelLUID,
		ledger:   ledger,
		physical: physical,
		laid:     map[netip.Prefix]route.Way{},
	}
}

func TestAMoveTheTableRefusedKeepsTheOldRouteAndIsMadeByTheNextFollow(t *testing.T) {
	ledger := &fakeLedger{table: map[route.HostRoute]bool{}, refuse: map[route.HostRoute]bool{}}
	router := routerOn(ledger, physical())
	destination := netip.MustParsePrefix("198.51.100.7/32")
	if failed := router.Add([]Route{{Destination: destination, Direction: DirectionBypass}}); len(failed) > 0 {
		t.Fatal(failed)
	}
	old := route.HostRoute{Destination: destination, LUID: physicalV4LUID, NextHop: physical().V4.NextHop}
	vpn := route.Way{LUID: 0x55, NextHop: netip.IPv4Unspecified()}
	withVPN := physical()
	withVPN.Routes = []route.ForeignRoute{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Way: vpn}}
	moved := route.HostRoute{Destination: destination, LUID: vpn.LUID, NextHop: vpn.NextHop}
	ledger.refuse[moved] = true

	if err := router.Follow(withVPN); err == nil {
		t.Error("a move the table refused was answered as made")
	}
	if !ledger.table[old] || ledger.table[moved] {
		t.Fatalf("the table holds %v after a refused move, want the old route alone", ledger.table)
	}

	if err := router.Follow(withVPN); err != nil {
		t.Fatal(err)
	}
	if ledger.table[old] || !ledger.table[moved] {
		t.Errorf("the table holds %v after the repeat, want the moved route alone", ledger.table)
	}
}

func TestARetriedFollowKeepsTheWayOutTheNetworkMovedToMeanwhile(t *testing.T) {
	ledger := &fakeLedger{table: map[route.HostRoute]bool{}, refuse: map[route.HostRoute]bool{}}
	router := routerOn(ledger, physical())
	destination := netip.MustParsePrefix("198.51.100.7/32")
	if failed := router.Add([]Route{{Destination: destination, Direction: DirectionBypass}}); len(failed) > 0 {
		t.Fatal(failed)
	}
	vpn := route.Way{LUID: 0x55, NextHop: netip.IPv4Unspecified()}
	withVPN := physical()
	withVPN.Routes = []route.ForeignRoute{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Way: vpn}}
	ledger.refuse[route.HostRoute{Destination: destination, LUID: vpn.LUID, NextHop: vpn.NextHop}] = true
	if err := router.Follow(withVPN); err == nil {
		t.Fatal("a move the table refused was answered as made")
	}

	moved := route.Physical{V4: route.Gateway{LUID: 0x7777, NextHop: netip.MustParseAddr("10.0.0.1")}}
	router.SetPhysical(moved)
	clear(ledger.refuse)
	if err := router.Refollow(); err != nil {
		t.Fatal(err)
	}

	next := netip.MustParsePrefix("203.0.113.9/32")
	if failed := router.Add([]Route{{Destination: next, Direction: DirectionBypass}}); len(failed) > 0 {
		t.Fatal(failed)
	}
	want := route.HostRoute{Destination: next, LUID: moved.V4.LUID, NextHop: moved.V4.NextHop}
	if !ledger.table[want] {
		t.Errorf("the table holds %v, want the next route on the way out the network moved to", ledger.table)
	}
}

func TestARouteLaidWhileTheWayOutMovedFollowsIt(t *testing.T) {
	ledger := &fakeLedger{table: map[route.HostRoute]bool{}, refuse: map[route.HostRoute]bool{}}
	router := routerOn(ledger, physical())
	destination := netip.MustParsePrefix("198.51.100.7/32")
	vpn := route.Way{LUID: 0x55, NextHop: netip.IPv4Unspecified()}
	withVPN := physical()
	withVPN.Routes = []route.ForeignRoute{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Way: vpn}}
	ledger.hold = func() {
		if err := router.Follow(withVPN); err != nil {
			t.Error(err)
		}
	}

	if failed := router.Add([]Route{{Destination: destination, Direction: DirectionBypass}}); len(failed) > 0 {
		t.Fatal(failed)
	}

	moved := route.HostRoute{Destination: destination, LUID: vpn.LUID, NextHop: vpn.NextHop}
	if len(ledger.table) != 1 || !ledger.table[moved] {
		t.Errorf("the table holds %v, want the route on the way out of now", ledger.table)
	}
}

// heldLedger is a [fakeLedger] whose every lay waits until the test lets it
// through, safe for two moves at once.
type heldLedger struct {
	mutex   sync.Mutex
	fake    fakeLedger
	adding  chan struct{}
	through chan struct{}
}

func (l *heldLedger) AddAll(routes []route.HostRoute, metric uint32) map[route.HostRoute]error {
	l.adding <- struct{}{}
	<-l.through
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.fake.AddAll(routes, metric)
}

func (l *heldLedger) RemoveAll(routes []route.HostRoute) error {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.fake.RemoveAll(routes)
}

func (l *heldLedger) Leaving(host route.HostRoute) bool {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.fake.Leaving(host)
}

// A pass over the network and a retry of the move may follow at once. The route both move to stays.
func TestTwoMovesOfTheSameRouteAtOnceLeaveItLaid(t *testing.T) {
	destination := netip.MustParsePrefix("198.51.100.7/32")
	old := route.HostRoute{Destination: destination, LUID: physicalV4LUID, NextHop: physical().V4.NextHop}
	ledger := &heldLedger{
		fake:    fakeLedger{table: map[route.HostRoute]bool{old: true}},
		adding:  make(chan struct{}, 2),
		through: make(chan struct{}, 2),
	}
	router := &HostRouter{
		tunnel:   tunnelLUID,
		ledger:   ledger,
		physical: physical(),
		laid:     map[netip.Prefix]route.Way{destination: wayOf(old)},
	}
	vpn := route.Way{LUID: 0x55, NextHop: netip.IPv4Unspecified()}
	withVPN := physical()
	withVPN.Routes = []route.ForeignRoute{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Way: vpn}}

	var moves sync.WaitGroup
	for range 2 {
		moves.Go(func() {
			if err := router.Follow(withVPN); err != nil {
				t.Error(err)
			}
		})
	}
	<-ledger.adding
	select {
	case <-ledger.adding:
	case <-time.After(200 * time.Millisecond):
	}
	ledger.through <- struct{}{}
	ledger.through <- struct{}{}
	moves.Wait()

	moved := route.HostRoute{Destination: destination, LUID: vpn.LUID, NextHop: vpn.NextHop}
	if router.laid[destination] != vpn || len(ledger.fake.table) != 1 || !ledger.fake.table[moved] {
		t.Errorf("the router holds %v, the table %v; want the moved route in both",
			router.laid[destination], ledger.fake.table)
	}
}

// One of two routes refuses to come away. The ledger tries it again, and only then is it counted gone.
func TestARouteThatStayedCountsAsLeftUntilTheLedgerTakesItBack(t *testing.T) {
	ledger := &fakeLedger{table: map[route.HostRoute]bool{}, refuse: map[route.HostRoute]bool{}, stuck: map[route.HostRoute]bool{}}
	router := routerOn(ledger, physical())
	observer := NewObserver(zoneRules(DirectionBypass, DirectionTunnel), router, nil, nil)
	moment := time.Unix(1_800_000_000, 0)
	observer.now = func() time.Time { return moment }
	stays := netip.MustParsePrefix("198.51.100.7/32")
	goes := netip.MustParsePrefix("198.51.100.8/32")
	observer.Observe([]Answer{
		{Name: "shop.example.ru", Address: stays.Addr(), TTL: time.Minute},
		{Name: "news.example.ru", Address: goes.Addr(), TTL: time.Minute},
	})
	stuck := route.HostRoute{Destination: stays, LUID: physicalV4LUID, NextHop: physical().V4.NextHop}
	ledger.stuck[stuck] = true

	observer.now = func() time.Time { return moment.Add(time.Hour) }
	if removed := observer.Expire(); len(removed) != 1 || removed[0] != goes {
		t.Errorf("removed %v, want %v alone", removed, goes)
	}
	if removed := observer.Expire(); len(removed) != 0 {
		t.Errorf("removed %v while the route still stands", removed)
	}

	delete(ledger.table, stuck)
	if removed := observer.Expire(); len(removed) != 1 || removed[0] != stays {
		t.Errorf("removed %v once the ledger took it back, want %v", removed, stays)
	}
}
