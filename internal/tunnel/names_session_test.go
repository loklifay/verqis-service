package tunnel

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/route"
	"verqis-service/internal/within"
)

func TestOnlyAPublicResolverOfTheNetworkGetsARoute(t *testing.T) {
	controller := &Controller{systemResolvers: []netip.Addr{
		netip.MustParseAddr("192.168.0.1"),
		netip.MustParseAddr("77.88.8.8"),
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("2a02:6b8::feed:ff"),
	}}

	bypass := controller.sessionBypass(NameRouting{SystemDNS: true}, route.Physical{})

	want := []netip.Prefix{
		netip.MustParsePrefix("77.88.8.8/32"),
		netip.MustParsePrefix("2a02:6b8::feed:ff/128"),
	}
	if !slices.Equal(bypass, want) {
		t.Errorf("bypass = %v, want %v", bypass, want)
	}
}

func TestWithoutSystemDNSTheBypassIsTheConfigs(t *testing.T) {
	controller := &Controller{systemResolvers: []netip.Addr{netip.MustParseAddr("77.88.8.8")}}
	listed := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	bypass := controller.sessionBypass(NameRouting{BypassPrefixes: listed}, route.Physical{})

	if !slices.Equal(bypass, listed) {
		t.Errorf("bypass = %v, want the config's own", bypass)
	}
}

func TestTheConnectedOnlyNetworksLeaveAsFarAsTheNetworkHoldsThem(t *testing.T) {
	controller := &Controller{}
	listed := []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")}
	routing := NameRouting{
		BypassPrefixes: listed,
		ConnectedLocalNetworks: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.168.0.0/16"),
		},
	}
	home := route.Physical{Connected: []route.Subnet{
		{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7, Index: 7},
		{Prefix: netip.MustParsePrefix("172.20.0.0/16"), LUID: 9, Index: 9},
	}}

	want := []netip.Prefix{listed[0], netip.MustParsePrefix("192.168.1.0/24")}
	if bypass := controller.sessionBypass(routing, home); !slices.Equal(bypass, want) {
		t.Errorf("bypass = %v at home, want %v", bypass, want)
	}
	if bypass := controller.sessionBypass(routing, route.Physical{}); !slices.Equal(bypass, listed) {
		t.Errorf("bypass = %v with no network, want only %v", bypass, listed)
	}
}

func TestANetworkBehindAGatewayLeavesOnlyWhileAnAdapterStandsNearIt(t *testing.T) {
	controller := &Controller{}
	listed := []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")}
	office := route.LocalRoute{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: netip.MustParseAddr("192.168.10.1")}
	routing := NameRouting{BypassPrefixes: listed, LocalRoutes: []route.LocalRoute{office}}
	home := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.10.0/24"), LUID: 7}}}

	if bypass, want := controller.sessionBypass(routing, home), []netip.Prefix{listed[0], office.Network}; !slices.Equal(bypass, want) {
		t.Errorf("bypass = %v beside the gateway, want %v", bypass, want)
	}
	if bypass := controller.sessionBypass(routing, route.Physical{}); !slices.Equal(bypass, listed) {
		t.Errorf("bypass = %v away from it, want only %v", bypass, listed)
	}
	var told [][]netip.Prefix
	controller.OnBypassPermits = func(bypass []netip.Prefix) { told = append(told, bypass) }
	controller.notePermits(0, routing, home)
	if len(told) != 1 || !slices.Contains(told[0], office.Network) {
		t.Errorf("the kill switch was told %v, want the network beside its gateway", told)
	}
}

func TestTheKillSwitchIsToldTheNarrowedNetworksOfTheCurrentSessionAlone(t *testing.T) {
	var told [][]netip.Prefix
	controller := &Controller{generation: 2, OnBypassPermits: func(bypass []netip.Prefix) {
		told = append(told, bypass)
	}}
	routing := NameRouting{ConnectedLocalNetworks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	office := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("10.20.0.0/16"), LUID: 7}}}

	controller.notePermits(1, routing, office)
	controller.notePermits(2, NameRouting{}, office)
	controller.notePermits(2, routing, office)

	if want := office.ConnectedPrefixes(); len(told) != 1 || !slices.Equal(told[0], want) {
		t.Errorf("the kill switch was told %v, want %v once", told, want)
	}
}

func TestAGatewayNoAdapterStandsNearIsReportedOncePerChange(t *testing.T) {
	var heard []Snapshot
	controller := &Controller{generation: 2}
	controller.OnState = func(snapshot Snapshot) { heard = append(heard, snapshot) }
	office := route.LocalRoute{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: netip.MustParseAddr("192.168.10.1")}
	away := route.Physical{LocalRoutes: []route.LocalRoute{office}}
	home := away
	home.Connected = []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.10.0/24"), LUID: 7, Index: 7}}

	controller.noteGateways(1, away)
	controller.noteGateways(2, away)
	controller.noteGateways(2, away)
	controller.noteGateways(2, home)

	if len(heard) != 2 {
		t.Fatalf("heard %d snapshots, want one per change", len(heard))
	}
	if got := heard[0].UnreachableGateways; !slices.Equal(got, []route.LocalRoute{office}) {
		t.Errorf("unreachable away = %v, want %v", got, office)
	}
	if got := heard[1].UnreachableGateways; len(got) != 0 {
		t.Errorf("unreachable at home = %v, want none", got)
	}
}

func TestAnEarlierSessionsLateWordIsDropped(t *testing.T) {
	controller := &Controller{generation: 2, nameRoutingState: dnsroute.RoutingActive}

	controller.noteNameRouting(1, dnsroute.RoutingFailed)

	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingActive {
		t.Errorf("the live session reads %v, written by the one before it", state)
	}
}

func TestAnswersWithoutTheirRoutesDegradeActingRulesUntilTheyAreBack(t *testing.T) {
	controller := &Controller{generation: 1}

	controller.noteNamesMissing(1, true)
	controller.noteNameRouting(1, dnsroute.RoutingActive)
	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingDegraded {
		t.Fatalf("reads %v with answers lacking their routes", state)
	}

	controller.noteNamesMissing(1, false)
	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingActive {
		t.Errorf("reads %v once every answer has its route", state)
	}
}

// A replaced observer clears after the new one is in place. Its "nothing
// missing" speaks of routes no longer the session's.
func TestAReplacedObserversClearDoesNotHideTheMissesOfTheCurrentOne(t *testing.T) {
	controller := &Controller{generation: 1}
	missingOne := func() *dnsroute.Observer {
		router := gatedRouter{Router: &laidRoutes{laid: map[netip.Prefix]bool{}}, gate: &stuckGate{refusals: 1}}
		observer := dnsroute.NewObserver(dnsroute.NameRules([]dnsroute.Rule{{Kind: dnsroute.KindZone, Value: "com", Direction: dnsroute.DirectionTunnel}}, dnsroute.DirectionBypass), router, nil, nil)
		observer.Watch(controller.watchMissing(1))
		observer.Observe([]dnsroute.Answer{{Name: "example.com", Address: netip.MustParseAddr("203.0.113.7"), TTL: time.Minute}})
		return observer
	}
	previous := missingOne()
	controller.mutex.Lock()
	controller.observer = previous
	controller.mutex.Unlock()
	controller.noteNameRouting(1, dnsroute.RoutingActive)

	current := missingOne()
	controller.mutex.Lock()
	controller.observer = current
	controller.mutex.Unlock()
	previous.Clear()

	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingDegraded {
		t.Fatalf("reads %v while the current observer lacks a route", state)
	}
	current.Clear()
	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingActive {
		t.Errorf("reads %v once the current observer lacks none", state)
	}
}

func TestMissingRoutesDoNotHideFailedRules(t *testing.T) {
	controller := &Controller{generation: 1, nameRoutingState: dnsroute.RoutingFailed}

	controller.noteNamesMissing(1, true)

	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingFailed {
		t.Errorf("reads %v, want the failure", state)
	}
}

func TestAConnectedSessionSettlesOnlyWhenItsOwnRaiseEnds(t *testing.T) {
	controller := &Controller{generation: 2, state: StateConnected}
	if !controller.Snapshot().Settling {
		t.Fatal("a session whose routes are still going in reads settled")
	}

	controller.noteSettled(1)
	if !controller.Snapshot().Settling {
		t.Fatal("the session before it settled the live one")
	}

	controller.noteSettled(2)
	if controller.Snapshot().Settling {
		t.Error("still settling after its raise ended")
	}
}

func TestNoSessionIsSettling(t *testing.T) {
	controller := &Controller{state: StateDisconnected}

	if controller.Snapshot().Settling {
		t.Error("a disconnected tunnel reads settling")
	}
}

// laidRoutes holds what was laid and taken back.
type laidRoutes struct{ laid map[netip.Prefix]bool }

func (r *laidRoutes) Add(routes []dnsroute.Route) map[netip.Prefix]error {
	for _, route := range routes {
		r.laid[route.Destination] = true
	}
	return nil
}

func (r *laidRoutes) Remove(destinations []netip.Prefix) error {
	for _, destination := range destinations {
		delete(r.laid, destination)
	}
	return nil
}

// stuckGate refuses its first [refusals] permits.
type stuckGate struct {
	refusals int
	open     []netip.Prefix
	retained []netip.Prefix
}

func (g *stuckGate) Retain(standing []netip.Prefix) error {
	g.retained = standing
	return nil
}

func (g *stuckGate) Permit(destination netip.Prefix) error {
	if g.refusals > 0 {
		g.refusals--
		return errors.New("the engine refused the filter")
	}
	g.open = append(g.open, destination)
	return nil
}

// The gate keeps open what routes into the tunnel still carry. A route past it
// needs nothing open.
func TestTheGateIsToldOnlyTheRoutesIntoTheTunnel(t *testing.T) {
	gate := &stuckGate{}
	router := gatedRouter{Router: &laidRoutes{laid: map[netip.Prefix]bool{}}, gate: gate}
	tunnelled := netip.MustParsePrefix("203.0.113.7/32")

	router.Retain([]dnsroute.Route{
		{Destination: tunnelled, Direction: dnsroute.DirectionTunnel},
		{Destination: netip.MustParsePrefix("203.0.113.8/32"), Direction: dnsroute.DirectionBypass},
	})

	if !slices.Equal(gate.retained, []netip.Prefix{tunnelled}) {
		t.Errorf("retained %v, want %v alone", gate.retained, tunnelled)
	}
}

func TestAnAddressTheGateKeptClosedIsMissedAndLaidAgainByTheNextAnswer(t *testing.T) {
	routes := &laidRoutes{laid: map[netip.Prefix]bool{}}
	gate := &stuckGate{refusals: 1}
	router := gatedRouter{Router: routes, gate: gate}
	answered := []dnsroute.Route{{
		Destination: netip.MustParsePrefix("203.0.113.7/32"),
		Direction:   dnsroute.DirectionTunnel,
	}}

	if failed := router.Add(answered); failed[answered[0].Destination] == nil {
		t.Fatal("an address the gate kept closed was reported routed")
	}
	if routes.laid[answered[0].Destination] {
		t.Error("the route to an address the gate kept closed stayed")
	}

	if failed := router.Add(answered); failed[answered[0].Destination] != nil {
		t.Fatalf("the next answer did not open the gate: %v", failed)
	}
	if !routes.laid[answered[0].Destination] || !slices.Equal(gate.open, []netip.Prefix{answered[0].Destination}) {
		t.Errorf("laid %v, open %v; want the address both routed and open", routes.laid, gate.open)
	}
}

// openAnswers is the kill switch's book of answered addresses. It refuses its
// first [refusals] permits.
type openAnswers struct {
	refusals int
	open     map[netip.Prefix]bool
}

func (a *openAnswers) PermitAnswer(destination netip.Prefix) error {
	if a.refusals > 0 {
		a.refusals--
		return errors.New("the engine refused the filter")
	}
	a.open[destination] = true
	return nil
}

func (a *openAnswers) ForgetAnswers(destinations []netip.Prefix) {
	for _, destination := range destinations {
		delete(a.open, destination)
	}
}

func (a *openAnswers) RetainAnswers(standing []netip.Prefix) {
	for destination := range a.open {
		if !slices.Contains(standing, destination) {
			delete(a.open, destination)
		}
	}
}

// A site named past the tunnel has no address until it is answered, and the
// kill switch must let out the address the answer routed there.
func TestAnAddressAnsweredPastTheTunnelIsLetOutForAsLongAsItsRoute(t *testing.T) {
	answers := &openAnswers{open: map[netip.Prefix]bool{}}
	router := (&Controller{AnswerPermits: answers}).permitted(&laidRoutes{laid: map[netip.Prefix]bool{}})
	rules := dnsroute.NameRules([]dnsroute.Rule{{Kind: dnsroute.KindZone, Value: "ru", Direction: dnsroute.DirectionBypass}}, dnsroute.DirectionTunnel)
	observer := dnsroute.NewObserver(rules, router, nil, nil)
	past := netip.MustParsePrefix("203.0.113.7/32")

	observer.Observe([]dnsroute.Answer{
		{Name: "example.ru", Address: past.Addr(), TTL: time.Minute},
		{Name: "example.com", Address: netip.MustParseAddr("203.0.113.8"), TTL: time.Minute},
	})
	if !answers.open[past] || len(answers.open) != 1 {
		t.Fatalf("open %v, want %v alone", answers.open, past)
	}

	observer.Clear()
	if len(answers.open) != 0 {
		t.Errorf("open %v after the routes came off", answers.open)
	}
}

func TestAnAddressTheKillSwitchKeptClosedIsMissedAndLaidAgainByTheNextAnswer(t *testing.T) {
	routes := &laidRoutes{laid: map[netip.Prefix]bool{}}
	answers := &openAnswers{refusals: 1, open: map[netip.Prefix]bool{}}
	router := permittedRouter{Router: routes, permits: answers}
	answered := []dnsroute.Route{{
		Destination: netip.MustParsePrefix("203.0.113.7/32"),
		Direction:   dnsroute.DirectionBypass,
	}}

	if failed := router.Add(answered); failed[answered[0].Destination] == nil {
		t.Fatal("an address the kill switch kept closed was reported routed")
	}
	if routes.laid[answered[0].Destination] {
		t.Error("the route to an address the kill switch kept closed stayed")
	}

	if failed := router.Add(answered); failed[answered[0].Destination] != nil {
		t.Fatalf("the next answer did not open the kill switch: %v", failed)
	}
	if !routes.laid[answered[0].Destination] || !answers.open[answered[0].Destination] {
		t.Errorf("laid %v, open %v; want the address both routed and open", routes.laid, answers.open)
	}
}

// Under it the tunnel gate keeps its own: routes into the tunnel.
func TestTheKillSwitchKeepsOpenOnlyTheRoutesStillPastTheTunnel(t *testing.T) {
	gate := &stuckGate{}
	stays, moved := netip.MustParsePrefix("203.0.113.7/32"), netip.MustParsePrefix("203.0.113.8/32")
	answers := &openAnswers{open: map[netip.Prefix]bool{stays: true, moved: true}}
	router := permittedRouter{Router: gatedRouter{Router: &laidRoutes{laid: map[netip.Prefix]bool{}}, gate: gate}, permits: answers}

	router.Retain([]dnsroute.Route{
		{Destination: stays, Direction: dnsroute.DirectionBypass},
		{Destination: moved, Direction: dnsroute.DirectionTunnel},
	})

	if !answers.open[stays] || answers.open[moved] {
		t.Errorf("open %v, want %v alone", answers.open, stays)
	}
	if !slices.Equal(gate.retained, []netip.Prefix{moved}) {
		t.Errorf("the gate retained %v, want %v", gate.retained, moved)
	}
}

// stayingRoutes cannot take [stayed] off.
type stayingRoutes struct {
	laidRoutes
	stayed netip.Prefix
}

func (r *stayingRoutes) Remove(destinations []netip.Prefix) error {
	_ = r.laidRoutes.Remove(destinations)
	r.laid[r.stayed] = true
	return &dnsroute.PartlyRemoved{Stayed: map[netip.Prefix]struct{}{r.stayed: {}}, Err: errors.New("the table refused")}
}

func TestARoutePastTheTunnelThatStayedKeepsItsAddressOpen(t *testing.T) {
	stayed, gone := netip.MustParsePrefix("203.0.113.7/32"), netip.MustParsePrefix("203.0.113.8/32")
	answers := &openAnswers{open: map[netip.Prefix]bool{stayed: true, gone: true}}
	router := permittedRouter{Router: &stayingRoutes{laidRoutes: laidRoutes{laid: map[netip.Prefix]bool{}}, stayed: stayed}, permits: answers}

	if err := router.Remove([]netip.Prefix{stayed, gone}); err == nil {
		t.Fatal("a removal that left a route reported none")
	}
	if !answers.open[stayed] || answers.open[gone] {
		t.Errorf("open %v, want %v alone", answers.open, stayed)
	}
}

// partRefusingRoutes does not lay [refused] and takes nothing off.
type partRefusingRoutes struct {
	refused netip.Prefix
	removed []netip.Prefix
}

func (r *partRefusingRoutes) Add([]dnsroute.Route) map[netip.Prefix]error {
	return map[netip.Prefix]error{r.refused: errors.New("the table refused")}
}

func (r *partRefusingRoutes) Remove(destinations []netip.Prefix) error {
	r.removed = append(r.removed, destinations...)
	return errors.New("the table refused")
}

func TestOnlyTheRoutesWhosePermitWasRefusedAreTakenBack(t *testing.T) {
	unlaid, closed := netip.MustParsePrefix("203.0.113.7/32"), netip.MustParsePrefix("203.0.113.8/32")
	opened, other := netip.MustParsePrefix("203.0.113.9/32"), netip.MustParsePrefix("203.0.113.10/32")
	gate := &stuckGate{refusals: 1}
	answers := &openAnswers{refusals: 1, open: map[netip.Prefix]bool{}}
	for _, test := range []struct {
		name            string
		direction, rest dnsroute.Direction
		over            func(dnsroute.Router) dnsroute.Router
		open            func() []netip.Prefix
		refusal         string
	}{
		{"the tunnel gate", dnsroute.DirectionTunnel, dnsroute.DirectionBypass,
			func(router dnsroute.Router) dnsroute.Router { return gatedRouter{Router: router, gate: gate} },
			func() []netip.Prefix { return gate.open }, "tunnel gate: the engine refused the filter"},
		{"the kill switch", dnsroute.DirectionBypass, dnsroute.DirectionTunnel,
			func(router dnsroute.Router) dnsroute.Router { return permittedRouter{Router: router, permits: answers} },
			func() []netip.Prefix { return slices.Collect(maps.Keys(answers.open)) }, "kill switch: the engine refused the filter"},
	} {
		t.Run(test.name, func(t *testing.T) {
			routes := &partRefusingRoutes{refused: unlaid}
			failed := test.over(routes).Add([]dnsroute.Route{
				{Destination: unlaid, Direction: test.direction},
				{Destination: closed, Direction: test.direction},
				{Destination: closed, Direction: test.direction},
				{Destination: opened, Direction: test.direction},
				{Destination: other, Direction: test.rest},
			})

			if len(failed) != 2 || failed[unlaid] == nil || failed[closed] == nil || failed[closed].Error() != test.refusal {
				t.Errorf("failed %v, want %v and %v", failed, unlaid, closed)
			}
			if !slices.Equal(routes.removed, []netip.Prefix{closed}) {
				t.Errorf("took back %v, want %v alone", routes.removed, closed)
			}
			if open := test.open(); !slices.Equal(open, []netip.Prefix{opened}) {
				t.Errorf("open %v, want %v alone", open, opened)
			}
		})
	}
}

func exposureOver(table routeTable) (func(string, []netip.Addr) bool, *dnsroute.Observer) {
	observer := dnsroute.NewObserver(table.routing.Rules, &laidRoutes{laid: map[netip.Prefix]bool{}}, nil, nil)
	return (&Controller{table: table}).exposureFor(observer), observer
}

func hinted(addresses ...string) []netip.Addr {
	hints := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		hints = append(hints, netip.MustParseAddr(address))
	}
	return hints
}

// An address the sites send past the tunnel takes any name's flows there, which
// the name rules alone cannot see.
func TestAnAddressPastTheTunnelExposesTheFlowsOfAnyName(t *testing.T) {
	exposed, _ := exposureOver(explained(withSites("2", "198.51.100.0/24")))

	if !exposed("example.com", hinted("192.0.2.1", "198.51.100.7")) {
		t.Error("a hint past the tunnel left the flows inside it")
	}
	if exposed("example.com", hinted("192.0.2.1")) {
		t.Error("a hint inside the tunnel was taken past it")
	}
	if exposed("example.com", nil) {
		t.Error("a name without hints left the tunnel default")
	}
}

func TestARuleAboutTheNameGoesBeforeItsAddresses(t *testing.T) {
	exposed, _ := exposureOver(explained(withNames("tunnel", rule("zone", "ru", "bypass"))))

	if !exposed("www.example.ru", hinted("192.0.2.1")) {
		t.Error("a name sent past the tunnel stayed inside it by its address")
	}
	if !exposed("www.example.ru", nil) {
		t.Error("a name sent past the tunnel stayed inside it without hints")
	}
}

// Another name's answer laid a host route for the address, which every flow to
// it now takes.
func TestAnAddressAnotherNameLaidPastTheTunnelExposesTheFlows(t *testing.T) {
	exposed, observer := exposureOver(explained(withNames("tunnel", rule("zone", "ru", "bypass"))))
	observer.Observe([]dnsroute.Answer{
		{Name: "bank.ru", Address: netip.MustParseAddr("198.51.100.7"), TTL: time.Minute},
	})

	if !exposed("cdn.example.com", hinted("198.51.100.7")) {
		t.Error("an address laid past the tunnel kept the flows inside it")
	}
}

func TestRoutesOwedReadAsFailedUntilTheyAreLaid(t *testing.T) {
	controller := &Controller{generation: 1, nameRoutingState: dnsroute.RoutingFailed}
	var waiting []func()
	controller.owedLays.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}

	controller.oweLays(1, nil)
	if snapshot := controller.Snapshot(); !snapshot.RoutesOwed || snapshot.NameRouting != dnsroute.RoutingFailed {
		t.Fatalf("reads %v, owed %v while the set is short", snapshot.NameRouting, snapshot.RoutesOwed)
	}

	runRetries(&waiting)
	if snapshot := controller.Snapshot(); snapshot.RoutesOwed || snapshot.NameRouting != dnsroute.RoutingActive {
		t.Errorf("reads %v, owed %v once the set stands", snapshot.NameRouting, snapshot.RoutesOwed)
	}
}

// resolvingRouting raises a resolver of its own and routes names.
func resolvingRouting() NameRouting {
	return NameRouting{
		Rules: dnsroute.Rules{List: []dnsroute.Rule{
			{Kind: dnsroute.KindDomain, Value: "example.ru", Direction: dnsroute.DirectionBypass},
		}},
		Listen:   netip.MustParseAddr("10.8.1.2"),
		Upstream: []string{"10.8.1.1"},
	}
}

// A dead resolver leaves the session, so another network cannot report it
// standing, and another is owed until one binds.
func TestADeadResolverIsTakenOutAndRaisedAgain(t *testing.T) {
	failed := new(dnsroute.Server)
	controller := &Controller{
		generation: 2, routing: resolvingRouting(), names: failed,
		nameRoutingState: dnsroute.RoutingActive, resolverState: dnsroute.ResolverActive,
	}
	var tries []func()
	controller.owedResolver.Schedule = func(_ time.Duration, again func()) { tries = append(tries, again) }

	controller.resolverFailed(2, failed)

	snapshot := controller.Snapshot()
	if snapshot.Resolver != dnsroute.ResolverFailed || snapshot.NameRouting != dnsroute.RoutingFailed {
		t.Errorf("reads resolver %v and routing %v, want both failed", snapshot.Resolver, snapshot.NameRouting)
	}
	if controller.names != nil {
		t.Error("the dead resolver stays the session's")
	}
	if !controller.owedResolver.owed() || len(tries) != 1 {
		t.Errorf("owed %v with %d tries scheduled, want one", controller.owedResolver.owed(), len(tries))
	}
}

// A resolver a live change raised meanwhile pays the debt, and the routing the
// dead one failed comes back.
func TestAResolverRaisedMeanwhilePaysTheDebt(t *testing.T) {
	failed := new(dnsroute.Server)
	controller := &Controller{
		generation: 2, routing: resolvingRouting(), names: failed,
		nameRoutingState: dnsroute.RoutingActive,
	}
	var tries []func()
	controller.owedResolver.Schedule = func(_ time.Duration, again func()) { tries = append(tries, again) }
	controller.resolverFailed(2, failed)

	controller.mutex.Lock()
	controller.names = new(dnsroute.Server)
	controller.mutex.Unlock()
	tries[0]()

	if controller.owedResolver.owed() {
		t.Error("a resolver standing still owes one")
	}
	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingActive {
		t.Errorf("routing reads %v once a resolver stands again", state)
	}
}

// A late word of a resolver already replaced, or of an earlier session, leaves
// the one standing alone.
func TestALateFailureOfAnotherResolverChangesNothing(t *testing.T) {
	standing := new(dnsroute.Server)
	for _, late := range []struct {
		name       string
		generation int
		server     *dnsroute.Server
	}{
		{"replaced", 2, new(dnsroute.Server)},
		{"earlier session", 1, standing},
	} {
		t.Run(late.name, func(t *testing.T) {
			controller := &Controller{
				generation: 2, routing: resolvingRouting(), names: standing,
				nameRoutingState: dnsroute.RoutingActive, resolverState: dnsroute.ResolverActive,
			}

			controller.resolverFailed(late.generation, late.server)

			if controller.names != standing || controller.owedResolver.owed() {
				t.Error("the standing resolver was taken out")
			}
			if state := controller.Snapshot().Resolver; state != dnsroute.ResolverActive {
				t.Errorf("reads %v", state)
			}
		})
	}
}

// A guard refused once is tried again by the policy standing then, with
// neither the config nor the network moving.
func TestARefusedDNSGuardIsTriedAgain(t *testing.T) {
	controller := &Controller{
		generation: 2,
		routing:    NameRouting{BypassLocalNetwork: true, Upstream: []string{"10.8.1.1"}},
	}
	refuse := true
	var protected [][]netip.Addr
	controller.protectNames = func(allowed, _, _ []netip.Addr, _ bool, _ func() bool) error {
		protected = append(protected, allowed)
		if refuse {
			return errors.New("the transaction was refused")
		}
		return nil
	}
	var tries []func()
	controller.owedGuard.Schedule = func(_ time.Duration, again func()) { tries = append(tries, again) }

	controller.startDNSGuard(2, controller.routing)
	if state := controller.Snapshot().DNSGuard; state != killswitch.DNSGuardFailed {
		t.Fatalf("reads %v after the refusal", state)
	}
	if len(tries) != 1 {
		t.Fatalf("%d tries scheduled after the refusal, want one", len(tries))
	}
	refuse = false
	tries[0]()

	if state := controller.Snapshot().DNSGuard; state != killswitch.DNSGuardActive {
		t.Errorf("reads %v after the retry", state)
	}
	if len(protected) != 2 || !slices.Equal(protected[1], []netip.Addr{netip.MustParseAddr("10.8.1.1")}) {
		t.Errorf("protected %v, want the session's resolver twice", protected)
	}
	if controller.owedGuard.owed() {
		t.Error("a guard standing is still owed")
	}
}

func TestTheGuardFollowsTheKillSwitchExceptions(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	controller := manager.wireGuard
	controller.generation = 2
	controller.routing = NameRouting{BypassLocalNetwork: true, Upstream: []string{"10.8.1.1"}}
	var refuse atomic.Bool
	installed := make(chan []netip.Addr, 4)
	controller.protectNames = func(_, excepted, _ []netip.Addr, _ bool, _ func() bool) error {
		installed <- excepted
		if refuse.Load() {
			return errors.New("the transaction was refused")
		}
		return nil
	}
	tries := make(chan func(), 1)
	controller.owedGuard.Schedule = func(_ time.Duration, again func()) { tries <- again }
	except := func(addresses ...string) {
		if err := manager.SetKillSwitch(string(killswitch.Soft), addresses, nil); err != nil {
			t.Fatalf("the exceptions were refused: %v", err)
		}
	}
	expect := func(about string, want ...netip.Addr) {
		t.Helper()
		if got := within.Receive(t, installed, about); !slices.Equal(got, want) {
			t.Errorf("%s: excepted %v, want %v", about, got, want)
		}
	}
	first, second := netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("1.1.1.1")

	except("9.9.9.9")
	controller.startDNSGuard(2, controller.routing)
	expect("the guard going up", first)
	except("9.9.9.9", "1.1.1.1")
	expect("a resolver added", first, second)
	except("9.9.9.9", "1.1.1.1")
	refuse.Store(true)
	except("1.1.1.1")
	expect("a resolver taken away", second)
	again := within.Receive(t, tries, "the refused set being owed")

	controller.mutex.Lock()
	controller.generation = 3
	controller.mutex.Unlock()
	again()
	except()
	controller.followExceptions()
	select {
	case excepted := <-installed:
		t.Errorf("a session that raised no guard was given one excepting %v", excepted)
	default:
	}
}

// The next session owes nothing for a guard the one before it could not raise.
func TestARefusedDNSGuardIsNotRaisedForTheNextSession(t *testing.T) {
	controller := &Controller{
		generation: 2,
		routing:    NameRouting{BypassLocalNetwork: true, Upstream: []string{"10.8.1.1"}},
	}
	asked := 0
	controller.protectNames = func(_, _, _ []netip.Addr, _ bool, _ func() bool) error {
		asked++
		return errors.New("the transaction was refused")
	}
	var tries []func()
	controller.owedGuard.Schedule = func(_ time.Duration, again func()) { tries = append(tries, again) }
	controller.startDNSGuard(2, controller.routing)

	controller.mutex.Lock()
	controller.generation = 3
	controller.mutex.Unlock()
	tries[0]()

	if asked != 1 || controller.owedGuard.owed() {
		t.Errorf("asked %d times and owed %v after the session ended", asked, controller.owedGuard.owed())
	}
}

// A refusal set that did not go in fails the rules even after the routes go in
// whole, until a retry puts it in.
func TestARefusedSetFailsTheRulesUntilARetryPutsItIn(t *testing.T) {
	refused := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	controller := &Controller{generation: 2, routing: NameRouting{RefusedPrefixes: refused}}
	fail := true
	var carried []bool
	controller.installRefusals = func(_ killswitch.Refusals, carry bool, _ func() bool) error {
		carried = append(carried, carry)
		if fail {
			return errors.New("the transaction was refused")
		}
		return nil
	}
	var tries []func()
	controller.owedRefusals.Schedule = func(_ time.Duration, again func()) { tries = append(tries, again) }

	controller.startRefusals(2, controller.routing)
	controller.noteNameRouting(2, dnsroute.RoutingActive)
	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingFailed {
		t.Fatalf("reads %v with the refusals missing and the routes laid", state)
	}
	if len(tries) != 1 {
		t.Fatalf("%d tries scheduled after the refusal, want one", len(tries))
	}
	fail = false
	tries[0]()

	if state := controller.Snapshot().NameRouting; state != dnsroute.RoutingActive {
		t.Errorf("reads %v once the set stands", state)
	}
	if !slices.Equal(carried, []bool{false, true}) {
		t.Errorf("carried %v, want a fresh set and then a replacement", carried)
	}
}

// Rules that no longer refuse anything owe no set.
func TestRulesThatStoppedRefusingOweNoSet(t *testing.T) {
	refused := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	controller := &Controller{generation: 2, routing: NameRouting{RefusedPrefixes: refused}}
	asked := 0
	controller.installRefusals = func(_ killswitch.Refusals, _ bool, _ func() bool) error {
		asked++
		return errors.New("the transaction was refused")
	}
	var tries []func()
	controller.owedRefusals.Schedule = func(_ time.Duration, again func()) { tries = append(tries, again) }
	controller.startRefusals(2, controller.routing)

	controller.mutex.Lock()
	controller.routing = NameRouting{}
	controller.mutex.Unlock()
	tries[0]()

	if asked != 1 || controller.owedRefusals.owed() || controller.Snapshot().NameRouting == dnsroute.RoutingFailed {
		t.Errorf("asked %d times, owed %v, reads %v", asked, controller.owedRefusals.owed(), controller.Snapshot().NameRouting)
	}
}

// A live change that drops a route the retry would lay again holds the retry
// off until the session holds the lists without it.
func TestARetryOfOwedRoutesWaitsForTheLiveChangeMovingThem(t *testing.T) {
	controller := &Controller{generation: 1, routing: NameRouting{
		TunnelPrefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}}
	var waiting []func()
	controller.owedLays.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}
	controller.oweLays(1, nil)

	controller.laying.Lock()
	retried := make(chan struct{})
	go func() {
		runRetries(&waiting)
		close(retried)
	}()
	select {
	case <-retried:
		t.Fatal("the retry laid routes while a live change moved them")
	case <-time.After(100 * time.Millisecond):
	}
	controller.mutex.Lock()
	controller.routing = NameRouting{}
	controller.mutex.Unlock()
	controller.laying.Unlock()

	select {
	case <-retried:
	case <-time.After(2 * time.Second):
		t.Fatal("the retry never ran")
	}
	if controller.Snapshot().RoutesOwed {
		t.Error("the routes the change dropped are still owed")
	}
}

// adapterAfter finds the adapter from the [tries]th look on.
func adapterAfter(tries int) func(time.Duration) (*route.Adapter, error) {
	looked := 0
	return func(time.Duration) (*route.Adapter, error) {
		looked++
		if looked < tries {
			return nil, errors.New("the adapter is not there yet")
		}
		return &route.Adapter{}, nil
	}
}

func TestAnAdapterThatAppearedLateGetsWhatWaitedForIt(t *testing.T) {
	controller := &Controller{generation: 1, findAdapterBy: adapterAfter(3)}
	var waiting []func()
	controller.owedAdapter.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}

	controller.raiseSession(1, NameRouting{})
	if !controller.owedAdapter.owed() {
		t.Fatal("an adapter that did not appear in time was not looked for again")
	}
	raised := 0
	controller.oweAdapter(1, func(*route.Adapter) { raised++ })
	runRetries(&waiting)

	if raised != 1 || controller.owedAdapter.owed() {
		t.Errorf("raised %d times, still owed %v; want once on the adapter found",
			raised, controller.owedAdapter.owed())
	}
}

func TestAnAdapterOfASessionGoneIsNotLookedForAgain(t *testing.T) {
	controller := &Controller{generation: 1, findAdapterBy: adapterAfter(2)}
	var waiting []func()
	controller.owedAdapter.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}
	raised := 0
	controller.oweAdapter(1, func(*route.Adapter) { raised++ })

	controller.mutex.Lock()
	controller.nextGenerationLocked()
	controller.mutex.Unlock()
	runRetries(&waiting)

	if raised != 0 || controller.owedAdapter.owed() {
		t.Errorf("raised %d times, still owed %v for a session gone", raised, controller.owedAdapter.owed())
	}
}

// A system list that would not read keeps the one before and is read again by
// itself: no network event may come to ask again.
func TestASystemResolverListThatWouldNotReadKeepsTheOneBefore(t *testing.T) {
	before := []netip.Addr{netip.MustParseAddr("192.168.0.1")}
	after := []netip.Addr{netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("192.168.1.1")}
	reads := [][]netip.Addr{before, nil, after}
	var told [][]netip.Addr
	var guarded [][]netip.Addr
	controller := &Controller{
		generation: 1,
		routing:    NameRouting{SystemDNS: true},
		readResolvers: func(uint64) ([]netip.Addr, error) {
			read := reads[0]
			reads = reads[1:]
			if read == nil {
				return nil, errors.New("the adapters could not be listed")
			}
			return read, nil
		},
		OnSystemResolvers: func(resolvers []netip.Addr) { told = append(told, resolvers) },
		protectNames: func(allowed, _, _ []netip.Addr, _ bool, _ func() bool) error {
			guarded = append(guarded, allowed)
			return nil
		},
	}
	var waiting []func()
	controller.owedSystemResolvers.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}

	controller.readSystemResolvers(1, 0)
	controller.readSystemResolvers(1, 0)

	if !slices.Equal(controller.currentSystemResolvers(), before) || len(told) != 1 {
		t.Fatalf("after a failed read the session names with %v, told %v", controller.currentSystemResolvers(), told)
	}
	runRetries(&waiting)

	if !slices.Equal(controller.currentSystemResolvers(), after) {
		t.Errorf("the read again names %v", controller.currentSystemResolvers())
	}
	if len(guarded) == 0 || !slices.Equal(guarded[len(guarded)-1], after) {
		t.Errorf("the guard holds %v", guarded)
	}
}

// The pass over a new network laid the routes for the list read on the one
// before. The list read again is the one that has to leave past the tunnel.
func TestASystemResolverListReadAgainMovesTheRoutesPastTheTunnel(t *testing.T) {
	before := []netip.Addr{netip.MustParseAddr("77.88.8.8")}
	after := []netip.Addr{netip.MustParseAddr("9.9.9.9")}
	failures := []error{errors.New("the adapters could not be listed"), nil}
	var laid [][]netip.Prefix
	controller := &Controller{
		generation:      1,
		routing:         NameRouting{SystemDNS: true},
		physical:        route.Physical{V4: route.Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.1.1")}},
		systemResolvers: before,
		readResolvers: func(uint64) ([]netip.Addr, error) {
			err := failures[0]
			failures = failures[1:]
			if err != nil {
				return nil, err
			}
			return after, nil
		},
		protectNames: func(_, _, _ []netip.Addr, _ bool, _ func() bool) error { return nil },
		layRoutesPast: func(_ route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
			laid = append(laid, prefixes)
			return len(prefixes), nil, nil
		},
	}
	var waiting []func()
	controller.owedSystemResolvers.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}

	controller.readSystemResolvers(1, 0)
	runRetries(&waiting)

	want := []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")}
	if len(laid) == 0 || !slices.Equal(laid[len(laid)-1], want) {
		t.Errorf("the routes past the tunnel were laid as %v, want %v", laid, want)
	}
}

// A retry of the system list that read the way out before a pass moved it lays
// first, so the pass's routes on the new way out are the ones left standing.
func TestASystemResolverRetryCannotLayOnTheWayOutAPassLeft(t *testing.T) {
	left := route.Physical{V4: route.Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.1.1")}}
	moved := route.Physical{V4: route.Gateway{LUID: 9, Index: 9, NextHop: netip.MustParseAddr("10.0.0.1")}}
	failures := []error{errors.New("the adapters could not be listed"), nil, nil}
	retryLaying := make(chan struct{})
	release := make(chan struct{})
	var laidOn sync.Mutex
	var ways []uint32
	controller := &Controller{
		generation:      1,
		routing:         NameRouting{SystemDNS: true},
		physical:        left,
		systemResolvers: []netip.Addr{netip.MustParseAddr("77.88.8.8")},
		findAdapterBy:   func(time.Duration) (*route.Adapter, error) { return &route.Adapter{}, nil },
		readPhysical:    func(uint64) (route.Physical, error) { return moved, nil },
		readResolvers: func(uint64) ([]netip.Addr, error) {
			err := failures[0]
			failures = failures[1:]
			return []netip.Addr{netip.MustParseAddr("9.9.9.9")}, err
		},
		protectNames: func(_, _, _ []netip.Addr, _ bool, _ func() bool) error { return nil },
		layRoutesPast: func(physical route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
			if physical.Interface().Index == left.Interface().Index {
				close(retryLaying)
				<-release
			}
			laidOn.Lock()
			ways = append(ways, physical.Interface().Index)
			laidOn.Unlock()
			return len(prefixes), nil, nil
		},
	}
	var waiting []func()
	controller.owedSystemResolvers.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}
	controller.readSystemResolvers(1, 0)

	retried := make(chan struct{})
	go func() {
		runRetries(&waiting)
		close(retried)
	}()
	within.Receive(t, retryLaying, "the retry laying the routes")
	rebound := make(chan struct{})
	go func() {
		controller.rebindToNetwork()
		close(rebound)
	}()
	select {
	case <-rebound:
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	for _, ended := range []chan struct{}{retried, rebound} {
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatal("the retry and the pass wait for each other")
		}
	}

	laidOn.Lock()
	defer laidOn.Unlock()
	if len(ways) == 0 || ways[len(ways)-1] != moved.Interface().Index {
		t.Errorf("the routes past the tunnel were laid by interfaces %v, the last one is to be %d", ways, moved.Interface().Index)
	}
}

// A live change that replaces the routes past the tunnel while a pass reads the
// network leaves its own set standing on the new way out, not the one before it.
func TestAPassLaysTheRoutesALiveChangeGaveWhileItReadTheNetwork(t *testing.T) {
	left := route.Physical{V4: route.Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.1.1")}}
	moved := route.Physical{V4: route.Gateway{LUID: 9, Index: 9, NextHop: netip.MustParseAddr("10.0.0.1")}}
	before := netip.MustParsePrefix("203.0.113.0/24")
	after := netip.MustParsePrefix("198.51.100.0/24")
	reading := make(chan struct{})
	answer := make(chan struct{})
	var laid [][]netip.Prefix
	controller := &Controller{
		generation:    1,
		routing:       NameRouting{BypassPrefixes: []netip.Prefix{before}},
		physical:      left,
		findAdapterBy: func(time.Duration) (*route.Adapter, error) { return &route.Adapter{}, nil },
		readPhysical: func(uint64) (route.Physical, error) {
			close(reading)
			<-answer
			return moved, nil
		},
		layRoutesPast: func(_ route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
			laid = append(laid, prefixes)
			return len(prefixes), nil, nil
		},
	}
	rebound := make(chan struct{})
	go func() {
		defer close(rebound)
		controller.rebindToNetwork()
	}()
	within.Receive(t, reading, "the rebind reading the network")
	controller.laying.Lock()
	controller.mutex.Lock()
	controller.routing = NameRouting{BypassPrefixes: []netip.Prefix{after}}
	controller.mutex.Unlock()
	controller.laying.Unlock()
	close(answer)
	within.Receive(t, rebound, "the rebind to return")

	if len(laid) == 0 || !slices.Contains(laid[len(laid)-1], after) || slices.Contains(laid[len(laid)-1], before) {
		t.Errorf("the pass laid %v, want the set the live change gave", laid)
	}
}

// A network that would not read is no move: the routes past the tunnel stay on
// the way out they stand on, the read is owed, and the next way out is laid once.
func TestANetworkThatWouldNotReadMovesNothingAndIsReadAgain(t *testing.T) {
	left := route.Physical{V4: route.Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.1.1")}}
	moved := route.Physical{V4: route.Gateway{LUID: 9, Index: 9, NextHop: netip.MustParseAddr("10.0.0.1")}}
	reads := []func() (route.Physical, error){
		func() (route.Physical, error) { return route.Physical{}, errors.New("the table would not read") },
		func() (route.Physical, error) { return route.Physical{V4: moved.V4, Unread: route.UnreadSubnets}, nil },
	}
	var laidOn []uint32
	controller := &Controller{
		generation:    1,
		routing:       NameRouting{BypassPrefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
		physical:      left,
		findAdapterBy: func(time.Duration) (*route.Adapter, error) { return &route.Adapter{}, nil },
		readPhysical: func(uint64) (route.Physical, error) {
			if len(reads) == 0 {
				return moved, nil
			}
			read := reads[0]
			reads = reads[1:]
			return read()
		},
		layRoutesPast: func(physical route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
			laidOn = append(laidOn, physical.Interface().Index)
			return len(prefixes), nil, nil
		},
	}
	var again []func()
	controller.owedNetworkRead.Schedule = func(_ time.Duration, retry func()) { again = append(again, retry) }

	for range 2 {
		controller.rebindToNetwork()
	}
	if len(laidOn) != 0 || controller.physical.Interface().Index != 7 {
		t.Fatalf("a read that failed laid on %v and left the session on #%d", laidOn, controller.physical.Interface().Index)
	}
	if len(again) != 1 {
		t.Fatalf("%d reads owed, want one", len(again))
	}

	again[0]()
	controller.rebindToNetwork()

	if !slices.Equal(laidOn, []uint32{9}) {
		t.Errorf("the routes past the tunnel were laid on %v, want #9 once", laidOn)
	}
	if controller.owedNetworkRead.owed() {
		t.Error("a read that succeeded is still owed")
	}
}

// No default route in either family is an answer, and the session moves to it.
func TestNoWayOutAtAllIsAMove(t *testing.T) {
	controller := &Controller{
		generation:    1,
		routing:       NameRouting{BypassPrefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
		physical:      route.Physical{V4: route.Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.1.1")}},
		findAdapterBy: func(time.Duration) (*route.Adapter, error) { return &route.Adapter{}, nil },
		readPhysical:  func(uint64) (route.Physical, error) { return route.Physical{}, route.ErrNoGateway },
		layRoutesPast: func(_ route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
			return 0, prefixes, nil
		},
	}

	controller.rebindToNetwork()

	if controller.physical.Interface().Found() || controller.owedNetworkRead.owed() {
		t.Errorf("no way out left the session on %+v", controller.physical)
	}
}

// A resolver changed by hand on any adapter moves no route, so the pass that
// hears it compares the whole list rather than the way out.
func TestAPassThatFindsTheSystemResolversChangedInPlaceTakesThem(t *testing.T) {
	before := []netip.Addr{netip.MustParseAddr("192.168.0.1")}
	after := []netip.Addr{netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("9.9.9.9")}
	reads := [][]netip.Addr{after, after}
	var told [][]netip.Addr
	controller := &Controller{
		generation:      1,
		routing:         NameRouting{SystemDNS: true},
		systemResolvers: before,
		readResolvers: func(uint64) ([]netip.Addr, error) {
			read := reads[0]
			reads = reads[1:]
			return read, nil
		},
		OnSystemResolvers: func(resolvers []netip.Addr) { told = append(told, resolvers) },
	}

	if !controller.systemResolversMoved(1, 0) {
		t.Fatal("a list changed in place was not taken")
	}
	if controller.systemResolversMoved(1, 0) {
		t.Error("the same list was taken again")
	}
	if !slices.Equal(controller.currentSystemResolvers(), after) || len(told) != 1 {
		t.Errorf("the session names with %v, told %v", controller.currentSystemResolvers(), told)
	}
}

// A retry of the system list that lays its routes only partly owes them again
// while a retry of the owed routes waits for the same routes: neither may hold
// what the other waits for.
func TestARetryOfTheSystemListAndOneOfTheOwedRoutesBothEnd(t *testing.T) {
	failures := []error{errors.New("the adapters could not be listed"), nil}
	var scheduled sync.Mutex
	var waiting []func()
	schedule := func(_ time.Duration, again func()) {
		scheduled.Lock()
		defer scheduled.Unlock()
		waiting = append(waiting, again)
	}
	controller := &Controller{
		generation:       1,
		routing:          NameRouting{SystemDNS: true},
		physical:         route.Physical{V4: route.Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.1.1")}},
		nameRoutingState: dnsroute.RoutingActive,
		systemResolvers:  []netip.Addr{netip.MustParseAddr("77.88.8.8")},
		findAdapterBy:    func(time.Duration) (*route.Adapter, error) { return &route.Adapter{}, nil },
		readResolvers: func(uint64) ([]netip.Addr, error) {
			err := failures[0]
			failures = failures[1:]
			return []netip.Addr{netip.MustParseAddr("9.9.9.9")}, err
		},
		protectNames: func(_, _, _ []netip.Addr, _ bool, _ func() bool) error { return nil },
	}
	controller.owedLays.Schedule = schedule
	controller.owedSystemResolvers.Schedule = schedule
	lays := 0
	retried := make(chan struct{})
	controller.layRoutesPast = func(_ route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
		lays++
		if lays > 1 {
			return len(prefixes), nil, nil
		}
		go func() {
			controller.owedLays.now()
			close(retried)
		}()
		for controller.owedLays.mutex.TryLock() {
			controller.owedLays.mutex.Unlock()
			time.Sleep(time.Millisecond)
		}
		return 0, nil, errors.New("the record would not write")
	}
	controller.oweLays(1, nil)
	controller.readSystemResolvers(1, 0)
	scheduled.Lock()
	readAgain := waiting[1]
	waiting = waiting[:1]
	scheduled.Unlock()

	read := make(chan struct{})
	go func() {
		readAgain()
		close(read)
	}()
	for _, ended := range []chan struct{}{read, retried} {
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatal("the two retries wait for each other")
		}
	}
	runRetries(&waiting)

	if snapshot := controller.Snapshot(); snapshot.RoutesOwed || snapshot.NameRouting != dnsroute.RoutingActive {
		t.Errorf("reads %v, owed %v once the routes are laid", snapshot.NameRouting, snapshot.RoutesOwed)
	}
}

func TestASessionStaysOnTheNetworkReadLast(t *testing.T) {
	left := route.Physical{V4: route.Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.1.1")}}
	last := route.Physical{V4: route.Gateway{LUID: 9, Index: 9, NextHop: netip.MustParseAddr("10.0.0.1")}}
	reading, release := make(chan struct{}), make(chan struct{})
	read := readsInTurn(reading, release, left, last)
	controller := &Controller{
		generation:   1,
		routing:      NameRouting{BypassPrefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
		readPhysical: func(uint64) (route.Physical, error) { return read(), nil },
		layRoutesPast: func(_ route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
			return len(prefixes), nil, nil
		},
	}

	passOvertaking(t, "(*Controller).rebind(", controller.rebindToNetwork, reading, release)

	if index := controller.physical.Interface().Index; index != 9 {
		t.Errorf("the routes past the tunnel leave by #%d, want #9", index)
	}
}

func TestOtherResolversOfTheNetworkLeaveTheRoutesOfNames(t *testing.T) {
	home := route.Physical{
		V4:        route.Gateway{LUID: 7, Index: 1, NextHop: netip.MustParseAddr("192.168.1.1")},
		Resolvers: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
	}
	routing := routingOf([]byte(withNames("tunnel", rule("zone", "ru", "bypass"))))
	laid := &laidRoutes{laid: map[netip.Prefix]bool{}}
	observer := dnsroute.NewObserver(routing.Rules, laid, nil, nil)
	server, err := dnsroute.Listen(
		netip.MustParseAddr("127.0.53.99"), dnsroute.Upstream{Servers: []string{"127.0.53.98"}}, observer, nil)
	if err != nil {
		t.Skipf("no resolver can listen here: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	now := home
	controller := &Controller{
		generation: 1, routing: routing, physical: home, names: server, observer: observer,
		readPhysical: func(uint64) (route.Physical, error) { return now, nil },
		layRoutesPast: func(_ route.Physical, prefixes []netip.Prefix, _ func() bool) (int, []netip.Prefix, error) {
			return len(prefixes), nil, nil
		},
	}
	bank := netip.MustParseAddr("198.51.100.7")
	observer.Observe([]dnsroute.Answer{{Name: "bank.ru", Address: bank, TTL: time.Hour}})

	now.Resolvers = []netip.Addr{netip.MustParseAddr("192.168.1.2")}
	controller.rebindToNetwork()
	if !laid.laid[netip.PrefixFrom(bank, 32)] {
		t.Error("the route of an answer went with the resolvers of the network")
	}
	if !slices.Equal(controller.physical.Resolvers, now.Resolvers) {
		t.Errorf("the session names with %v", controller.physical.Resolvers)
	}

	now.V4.NextHop = netip.MustParseAddr("192.168.1.254")
	controller.rebindToNetwork()
	if len(laid.laid) != 0 {
		t.Errorf("another gateway left the routes %v", laid.laid)
	}
}
