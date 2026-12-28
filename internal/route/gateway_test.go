package route

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

const tunnelLUID = 0x1234

func candidate(luid uint64, metric uint32, up bool) GatewayCandidate {
	return GatewayCandidate{
		Gateway: Gateway{
			LUID:    luid,
			Index:   uint32(luid),
			NextHop: netip.MustParseAddr("192.168.0.1"),
			Metric:  metric,
		},
		Up: up,
	}
}

func TestAPartThatWouldNotReadIsKeptAndAnAbsentOneIsNot(t *testing.T) {
	held := func(prefix string, index uint32) ForeignRoute {
		return ForeignRoute{Prefix: netip.MustParsePrefix(prefix), Index: index}
	}
	previous := Physical{
		V4: Gateway{LUID: 7, Index: 7}, V6: Gateway{LUID: 12, Index: 12},
		Routes:    []ForeignRoute{held("10.0.0.0/8", 3), held("fd00::/8", 4)},
		Connected: []Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), Index: 7}},
	}
	read := Physical{V4: Gateway{LUID: 8, Index: 8}, Routes: []ForeignRoute{held("172.16.0.0/12", 5)}}

	if kept := read.Keeping(previous); kept.V6.Found() || len(kept.Routes) != 1 || kept.Connected != nil {
		t.Errorf("a whole reading took %+v from the one before", kept)
	}
	read.Unread = UnreadV6 | UnreadSubnets
	kept := read.Keeping(previous)
	if kept.V4.Index != 8 || kept.V6.Index != 12 || len(kept.Connected) != 1 {
		t.Errorf("kept %+v, want IPv4 as read with IPv6 and the subnets of before", kept)
	}
	if want := []ForeignRoute{read.Routes[0], previous.Routes[1]}; !slices.Equal(kept.Routes, want) {
		t.Errorf("the routes are %v, want %v", kept.Routes, want)
	}
}

// A family with no default route is an answer, one whose table failed is not:
// neither may pass for the other, alone or beside a family that read.
func TestAFamilyThatWouldNotReadIsNotOneWithoutAWayOut(t *testing.T) {
	failed := errors.New("the table would not read")
	for name, want := range map[string]struct {
		errV4, errV6 error
		unread       Unread
		err          error
	}{
		"both read":            {},
		"no IPv6":              {errV6: ErrNoGateway},
		"IPv6 unread":          {errV6: failed, unread: UnreadV6},
		"neither has one":      {errV4: ErrNoGateway, errV6: ErrNoGateway, err: ErrNoGateway},
		"IPv4 unread, no IPv6": {errV4: failed, errV6: ErrNoGateway, unread: UnreadV4, err: failed},
		"no IPv4, IPv6 unread": {errV4: ErrNoGateway, errV6: failed, unread: UnreadV6, err: failed},
		"neither read":         {errV4: failed, errV6: failed, unread: UnreadV4 | UnreadV6, err: failed},
	} {
		t.Run(name, func(t *testing.T) {
			unread, err := physicalFamilies(want.errV4, want.errV6)
			if unread != want.unread || !errors.Is(err, want.err) || (want.err == nil) != (err == nil) {
				t.Errorf("answered %b, %v; want %b, %v", unread, err, want.unread, want.err)
			}
		})
	}
}

func TestTheTunnelIsNotAWayOutOfTheMachine(t *testing.T) {
	ranked := RankGateways([]GatewayCandidate{
		candidate(tunnelLUID, 0, true),
		candidate(7, 25, true),
	}, tunnelLUID)

	if len(ranked) != 1 {
		t.Fatalf("ways out = %v, want the physical interface alone", ranked)
	}
	if ranked[0].LUID != 7 {
		t.Fatalf("left by %#x, want the physical interface", ranked[0].LUID)
	}
}

func TestAnInterfaceThatIsDownIsNotAWayOut(t *testing.T) {
	ranked := RankGateways([]GatewayCandidate{
		candidate(7, 5, false),
		candidate(9, 35, true),
	}, tunnelLUID)

	if len(ranked) != 1 || ranked[0].LUID != 9 {
		t.Fatalf("ways out = %v, want the interface that is up", ranked)
	}
}

func TestTheMetricsOfTheRouteAndTheInterfaceAreAdded(t *testing.T) {
	ethernet := GatewayCandidate{
		Gateway: Gateway{LUID: 7, Metric: 0 + 25},
		Up:      true,
	}
	wireless := GatewayCandidate{
		Gateway: Gateway{LUID: 9, Metric: 0 + 50},
		Up:      true,
	}

	ranked := RankGateways([]GatewayCandidate{wireless, ethernet}, tunnelLUID)

	if ranked[0].LUID != 7 {
		t.Fatalf("left by %#x, want the cheaper interface", ranked[0].LUID)
	}
}

func TestTheWaysOutAreRankedCheapestFirstAndTiesKeepTheTableOrder(t *testing.T) {
	ranked := RankGateways([]GatewayCandidate{
		candidate(3, 50, true),
		candidate(9, 25, true),
		candidate(5, 50, true),
		candidate(7, 25, true),
	}, tunnelLUID)

	want := []uint64{9, 7, 3, 5}
	if len(ranked) != len(want) {
		t.Fatalf("ways out = %v, want %d of them", ranked, len(want))
	}
	for index, luid := range want {
		if ranked[index].LUID != luid {
			t.Errorf("way out %d is %#x, want %#x", index, ranked[index].LUID, luid)
		}
	}
}

func TestNoWayOutIsAnAnswer(t *testing.T) {
	if ranked := RankGateways(nil, tunnelLUID); len(ranked) != 0 {
		t.Error("found a way out of an empty table")
	}
	if ranked := RankGateways([]GatewayCandidate{
		candidate(tunnelLUID, 0, true),
	}, tunnelLUID); len(ranked) != 0 {
		t.Error("the tunnel alone counted as a way out")
	}
}

func TestZeroExcludesNothing(t *testing.T) {
	ranked := RankGateways([]GatewayCandidate{candidate(7, 25, true)}, 0)

	if len(ranked) != 1 || ranked[0].LUID != 7 {
		t.Fatalf("ways out = %v, want the only interface there is", ranked)
	}
}

// reaching is [c] with the system's probe answering through it.
func reaching(c GatewayCandidate) GatewayCandidate {
	c.Internet = true
	return c
}

func TestAWayOutReachingTheInternetOutranksACheaperOneThatDoesNot(t *testing.T) {
	ranked := RankGateways([]GatewayCandidate{
		candidate(7, 25, true),
		reaching(candidate(9, 35, true)),
	}, tunnelLUID)

	if len(ranked) != 2 || ranked[0].LUID != 9 || ranked[1].LUID != 7 {
		t.Fatalf("ways out = %v, want the one reaching the internet before the cheaper router without WAN", ranked)
	}
}

func TestTheWaysOutReachingTheInternetAreRankedByMetricAmongThemselves(t *testing.T) {
	ranked := RankGateways([]GatewayCandidate{
		reaching(candidate(3, 50, true)),
		candidate(5, 25, true),
		reaching(candidate(7, 35, true)),
		candidate(9, 10, true),
	}, tunnelLUID)

	want := []uint64{7, 3, 9, 5}
	if len(ranked) != len(want) {
		t.Fatalf("ways out = %v, want %d of them", ranked, len(want))
	}
	for index, luid := range want {
		if ranked[index].LUID != luid {
			t.Errorf("way out %d is %#x, want %#x", index, ranked[index].LUID, luid)
		}
	}
}

func TestTheTunnelIsNotAWayOutEvenWhereTheInternetIsSeenThroughIt(t *testing.T) {
	ranked := RankGateways([]GatewayCandidate{
		reaching(candidate(tunnelLUID, 0, true)),
		candidate(7, 25, true),
	}, tunnelLUID)

	if len(ranked) != 1 || ranked[0].LUID != 7 {
		t.Fatalf("ways out = %v, want the physical interface alone", ranked)
	}
}

func TestAnInterfaceThatIsDownIsNotAWayOutEvenReachingTheInternet(t *testing.T) {
	ranked := RankGateways([]GatewayCandidate{
		reaching(candidate(7, 25, false)),
		candidate(9, 35, true),
	}, tunnelLUID)

	if len(ranked) != 1 || ranked[0].LUID != 9 {
		t.Fatalf("ways out = %v, want the interface that is up", ranked)
	}
}

func TestTheInterfaceOfTheMachineIsTheFirstFamilyWhereThereIsOne(t *testing.T) {
	both := Physical{
		V4: Gateway{LUID: 7, Index: 7},
		V6: Gateway{LUID: 9, Index: 9},
	}
	if both.Interface().LUID != 7 {
		t.Errorf("stood on %#x, want the IPv4 interface", both.Interface().LUID)
	}

	sixth := Physical{V6: Gateway{LUID: 9, Index: 9}}
	if sixth.Interface().LUID != 9 {
		t.Errorf("stood on %#x, want the IPv6 interface", sixth.Interface().LUID)
	}

	if (Physical{}).Interface().Found() {
		t.Error("a machine with no way out claimed an interface")
	}
}

func TestAWayOutWithNoNextHopIsStillAWayOut(t *testing.T) {
	if !(Gateway{LUID: 7}).Found() {
		t.Error("a route with no next hop was read as no route at all")
	}
}

func TestOnlyAMovedWayOutIsANewOne(t *testing.T) {
	home := Physical{
		V4:        Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.0.1"), Metric: 25},
		Resolvers: []netip.Addr{netip.MustParseAddr("192.168.0.1")},
	}

	remetered := home
	remetered.V4.Metric = 35
	if !home.SameWayOut(remetered) {
		t.Error("a metric Windows recomputed was read as a move")
	}
	renamed := home
	renamed.Resolvers = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	if !home.SameWayOut(renamed) {
		t.Error("other resolvers were read as another way out")
	}

	for name, moved := range map[string]Physical{
		"another interface": {V4: Gateway{LUID: 3, NextHop: home.V4.NextHop}, Resolvers: home.Resolvers},
		"another gateway":   {V4: Gateway{LUID: 7, NextHop: netip.MustParseAddr("192.168.0.254")}, Resolvers: home.Resolvers},
		"no way out":        {},
	} {
		if home.SameWayOut(moved) {
			t.Errorf("%s was read as the same way out", name)
		}
	}
}

func TestTheNarrowestRouteHoldingARangeIsItsWayAndTheCheaperBreaksATie(t *testing.T) {
	gateway := Gateway{LUID: 7, NextHop: netip.MustParseAddr("192.168.0.1")}
	physical := Physical{
		V4: gateway,
		Routes: []ForeignRoute{
			{Prefix: netip.MustParsePrefix("100.64.0.0/10"), Way: Way{LUID: 3}, Metric: 5},
			{Prefix: netip.MustParsePrefix("100.68.0.0/16"), Way: Way{LUID: 4}, Metric: 50},
			{Prefix: netip.MustParsePrefix("100.68.0.0/16"), Way: Way{LUID: 5}, Metric: 10},
		},
	}

	for prefix, want := range map[string]uint64{
		"100.68.1.0/24": 5,
		"100.68.0.0/16": 5,
		"100.66.0.0/16": 3,
		"100.0.0.0/8":   7,
		"5.8.0.0/16":    7,
	} {
		way, found := physical.WayFor(netip.MustParsePrefix(prefix))
		if !found || way.LUID != want {
			t.Errorf("%s leaves by %#x (found %v), want %#x", prefix, way.LUID, found, want)
		}
	}
	if way, _ := physical.WayFor(netip.MustParsePrefix("5.8.0.0/16")); way.NextHop != gateway.NextHop {
		t.Errorf("the default route was taken without its next hop: %v", way.NextHop)
	}
	if _, found := physical.WayFor(netip.MustParsePrefix("2001:db8::/32")); found {
		t.Error("a family with neither a route nor a gateway was given a way")
	}
}

func TestAServerIsDialledThroughTheNarrowestRouteHoldingItElseItsFamilysDefault(t *testing.T) {
	physical := Physical{
		V4: Gateway{LUID: 7, Index: 7, NextHop: netip.MustParseAddr("192.168.0.1")},
		Routes: []ForeignRoute{
			{Prefix: netip.MustParsePrefix("100.64.0.0/10"), Way: Way{LUID: 3}, Index: 3},
			{Prefix: netip.MustParsePrefix("100.68.0.0/16"), Way: Way{LUID: 5}, Index: 5},
		},
	}

	for server, want := range map[string]uint32{
		"100.68.3.4":         5,
		"::ffff:100.68.3.4":  5,
		"100.66.0.1":         3,
		"203.0.113.9":        7,
		"::ffff:203.0.113.9": 7,
	} {
		way, found := physical.UplinkFor(netip.MustParseAddr(server))
		if !found || way.Index != want {
			t.Errorf("%s leaves by %d (found %v), want %d", server, way.Index, found, want)
		}
	}
	if _, found := physical.UplinkFor(netip.MustParseAddr("2001:db8::7")); found {
		t.Error("a server of a family with neither a route nor a default was given an uplink")
	}
}

func TestTheInterfacesPastTheTunnelAddOnlyThoseOfARouteToTheInternet(t *testing.T) {
	physical := Physical{
		V4: Gateway{LUID: 7, Index: 7},
		V6: Gateway{LUID: 8, Index: 8},
		Routes: []ForeignRoute{
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Index: 12},
			{Prefix: netip.MustParsePrefix("172.20.0.0/16"), Index: 30},
			{Prefix: netip.MustParsePrefix("2001:db8::/32"), Index: 9},
			{Prefix: netip.MustParsePrefix("192.168.1.0/24"), Index: 7},
			{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Index: 12},
		},
	}

	if got, want := physical.Interfaces(), []uint32{7, 8, 9, 12}; !slices.Equal(got, want) {
		t.Errorf("the interfaces are %v, want %v", got, want)
	}
}

func TestOnlyAMovedRouteOfAnotherAdapterIsANewOne(t *testing.T) {
	home := Physical{Routes: []ForeignRoute{
		{Prefix: netip.MustParsePrefix("100.68.0.0/16"), Way: Way{LUID: 4}, Metric: 10},
	}}

	remetered := Physical{Routes: []ForeignRoute{{Prefix: home.Routes[0].Prefix, Way: home.Routes[0].Way, Metric: 90}}}
	if !home.SameRoutes(remetered) {
		t.Error("a metric Windows recomputed was read as a move")
	}
	if !home.SameWayOut(Physical{}) {
		t.Error("another adapter's routes were read as a move of the way out")
	}
	for name, moved := range map[string]Physical{
		"another adapter": {Routes: []ForeignRoute{{Prefix: home.Routes[0].Prefix, Way: Way{LUID: 5}}}},
		"gone":            {},
	} {
		if home.SameRoutes(moved) {
			t.Errorf("%s was read as the same routes", name)
		}
	}
}

func TestRemeteredRoutesAreNewOnlyWhereAnotherAdapterNowHoldsThePrefix(t *testing.T) {
	prefix := netip.MustParsePrefix("100.68.0.0/16")
	metered := func(first, second uint32) Physical {
		return Physical{Routes: []ForeignRoute{
			{Prefix: prefix, Way: Way{LUID: 4}, Metric: first},
			{Prefix: prefix, Way: Way{LUID: 5}, Metric: second},
		}}
	}
	home := metered(10, 50)

	if !home.SameRoutes(metered(20, 90)) {
		t.Error("metrics that kept the cheaper adapter were read as a move")
	}
	if home.SameRoutes(metered(50, 10)) {
		t.Error("swapped metrics that handed the prefix to another adapter were read as the same routes")
	}

	three := func(first, second, third uint32) Physical {
		return Physical{Routes: []ForeignRoute{
			{Prefix: prefix, Way: Way{LUID: 4}, Metric: first},
			{Prefix: prefix, Way: Way{LUID: 5}, Metric: second},
			{Prefix: prefix, Way: Way{LUID: 6}, Metric: third},
		}}
	}
	if !three(10, 50, 70).SameRoutes(three(10, 90, 30)) {
		t.Error("metrics moved among the adapters that do not hold the prefix were read as a move")
	}
}

// Two adapters declare the prefix at one metric: the first listed holds it, so
// a metric that takes it from the first is a move.
func TestATieOfMetricsIsHeldByTheFirstRouteListed(t *testing.T) {
	prefix := netip.MustParsePrefix("100.68.0.0/16")
	listed := func(second uint32) Physical {
		return Physical{Routes: []ForeignRoute{
			{Prefix: prefix, Way: Way{LUID: 4}, Metric: 10},
			{Prefix: prefix, Way: Way{LUID: 5}, Metric: second},
		}}
	}
	home := listed(10)

	if held, _ := home.RouteHolding(prefix); held.LUID != 4 {
		t.Fatalf("held by %d, want the first listed", held.LUID)
	}
	if !home.SameRoutes(listed(11)) {
		t.Error("a metric that left the prefix with the first listed was read as a move")
	}
	if home.SameRoutes(listed(9)) {
		t.Error("a metric that took the prefix from the first listed was read as the same routes")
	}
}

// tableOf is [count] host routes on two adapters, as a country's list leaves
// them.
func tableOf(count int) Physical {
	routes := make([]ForeignRoute, 0, count)
	for index := range count {
		address := netip.AddrFrom4([4]byte{10, byte(index >> 16), byte(index >> 8), byte(index)})
		routes = append(routes, ForeignRoute{
			Prefix: netip.PrefixFrom(address, 32),
			Way:    Way{LUID: uint64(4 + index%2)},
			Metric: uint32(index % 7),
		})
	}
	return Physical{Routes: routes}
}

func BenchmarkSameRoutesOfAnUnchangedTable(b *testing.B) {
	for _, count := range []int{1_000, 10_000} {
		table, again := tableOf(count), tableOf(count)
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			for b.Loop() {
				if !table.SameRoutes(again) {
					b.Fatal("an unchanged table was read as a move")
				}
			}
		})
	}
}

func TestTheConnectedSubnetsAreThoseOfTheAdaptersThatAreUpButTheTunnel(t *testing.T) {
	addresses := map[uint64][]netip.Prefix{
		7:          {netip.MustParsePrefix("192.168.1.23/24"), netip.MustParsePrefix("fe80::1/64")},
		8:          {netip.MustParsePrefix("10.20.0.5/16")},
		9:          {netip.MustParsePrefix("172.20.0.1/16")},
		tunnelLUID: {netip.MustParsePrefix("10.8.1.2/32")},
	}
	up := func(luid uint64) (LinkAdapter, bool) {
		return LinkAdapter{LUID: luid, Index: uint32(luid) + 100}, luid != 9
	}

	got, _ := adaptersOf(addresses, tunnelLUID, up)

	want := []Subnet{
		{Prefix: netip.MustParsePrefix("10.20.0.0/16"), LUID: 8, Index: 108},
		{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7, Index: 107},
	}
	if !slices.Equal(got, want) {
		t.Errorf("connected = %v, want %v", got, want)
	}
}

func TestOnlyAnIPv6LinkLocalAddressMakesAnAdapterALinkLocalOne(t *testing.T) {
	addresses := map[uint64][]netip.Prefix{
		7: {netip.MustParsePrefix("fe80::1/64")},
		8: {netip.MustParsePrefix("169.254.3.4/16")},
		9: {netip.MustParsePrefix("fd00::1/64")},
	}
	up := func(luid uint64) (LinkAdapter, bool) {
		return LinkAdapter{LUID: luid, Index: uint32(luid) + 100}, true
	}

	_, got := adaptersOf(addresses, tunnelLUID, up)

	if want := []LinkAdapter{{LUID: 7, Index: 107}}; !slices.Equal(got, want) {
		t.Errorf("link-local adapters = %v, want %v", got, want)
	}
}

func TestOnlyAnotherSubnetIsAnotherNetwork(t *testing.T) {
	lan := Subnet{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7, Index: 7}
	home := Physical{
		V4:        Gateway{LUID: 7, NextHop: netip.MustParseAddr("192.168.1.1")},
		Connected: []Subnet{lan},
	}

	if !home.SameSubnets(Physical{Connected: []Subnet{lan}}) {
		t.Error("the same subnet was read as another network")
	}
	for name, connected := range map[string][]Subnet{
		"an adapter that came up":       {lan, {Prefix: netip.MustParsePrefix("172.20.0.0/16"), LUID: 9, Index: 9}},
		"the subnet on another adapter": {{Prefix: lan.Prefix, LUID: 8, Index: 8}},
	} {
		moved := home
		moved.Connected = connected
		if home.SameSubnets(moved) {
			t.Errorf("%s was not read as another network", name)
		}
		if !home.SameWayOut(moved) {
			t.Errorf("%s was read as a move of the way out", name)
		}
	}
}

// An office network behind a router of the LAN, which the default gateway
// does not know. LAN-03
func behindARouter() Physical {
	return Physical{
		V4: Gateway{LUID: 7, Index: 4, NextHop: netip.MustParseAddr("192.168.1.1")},
		Routes: []ForeignRoute{
			{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Way: Way{LUID: 3}, Index: 3},
		},
		Connected: []Subnet{
			{Prefix: netip.MustParsePrefix("192.168.0.0/16"), LUID: 9, Index: 9},
			{Prefix: netip.MustParsePrefix("192.168.10.0/24"), LUID: 8, Index: 5},
			{Prefix: netip.MustParsePrefix("192.168.10.0/24"), LUID: 6, Index: 2},
		},
		LocalRoutes: []LocalRoute{
			{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: netip.MustParseAddr("192.168.10.1")},
			{Network: netip.MustParsePrefix("10.60.0.0/16"), Gateway: netip.MustParseAddr("172.31.0.1")},
		},
	}
}

func TestANetworkBehindARouterLeavesByItsGatewayOverAnyOtherRoute(t *testing.T) {
	physical := behindARouter()
	want := Way{LUID: 6, NextHop: netip.MustParseAddr("192.168.10.1")}

	for _, prefix := range []string{"10.50.0.0/16", "10.50.3.0/24"} {
		way, found := physical.WayFor(netip.MustParsePrefix(prefix))
		if !found || way != want {
			t.Errorf("%s leaves by %+v (found %v), want %+v on the narrowest subnet, the lower index", prefix, way, found, want)
		}
	}
	if _, index, named, found := physical.ThroughGateway(netip.MustParsePrefix("10.50.9.9/32")); !named || !found || index != 2 {
		t.Errorf("a host of the network is dialled on interface %d (named %v, found %v), want 2", index, named, found)
	}
	if way, _ := physical.WayFor(netip.MustParsePrefix("10.0.0.0/8")); way.LUID != 3 {
		t.Errorf("a range wider than the network leaves by %+v, want the foreign route", way)
	}
}

func TestANetworkWhoseGatewayNoAdapterStandsNearLeavesAsTheRestOfTheTableSays(t *testing.T) {
	physical := behindARouter()

	if way, found := physical.WayFor(netip.MustParsePrefix("10.60.0.0/16")); !found || way.LUID != 3 {
		t.Errorf("the network leaves by %+v (found %v), want the foreign route holding it", way, found)
	}
	if got, want := physical.ReachableLocalNetworks(), []netip.Prefix{physical.LocalRoutes[0].Network}; !slices.Equal(got, want) {
		t.Errorf("reachable = %v, want %v", got, want)
	}
	if got, want := physical.UnreachableGateways(), []LocalRoute{physical.LocalRoutes[1]}; !slices.Equal(got, want) {
		t.Errorf("unreachable = %v, want %v", got, want)
	}
	physical.Connected = nil
	if got := physical.ReachableLocalNetworks(); got != nil {
		t.Errorf("reachable with no network = %v, want none", got)
	}
	if got := physical.UnreachableGateways(); !slices.Equal(got, physical.LocalRoutes) {
		t.Errorf("unreachable with no network = %v, want every route", got)
	}
}

func TestEachLocalRouteIsJudgedByTheGatewayItsNetworkLeavesBy(t *testing.T) {
	physical := behindARouter()
	near, far := netip.MustParseAddr("192.168.10.1"), netip.MustParseAddr("172.31.0.1")
	physical.LocalRoutes = []LocalRoute{
		{Network: netip.MustParsePrefix("10.0.0.0/8"), Gateway: near},
		{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: far},
		{Network: netip.MustParsePrefix("10.50.3.0/24"), Gateway: near},
		// Named again through the other gateway, where the first one is taken.
		{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: near},
		{Network: netip.MustParsePrefix("10.50.3.7/24"), Gateway: far},
	}

	var reachable []netip.Prefix
	var unreachable []LocalRoute
	for _, local := range physical.LocalRoutes {
		if _, _, _, found := physical.ThroughGateway(local.Network); found {
			reachable = append(reachable, local.Network)
		} else {
			unreachable = append(unreachable, local)
		}
	}
	if len(reachable) != 3 || len(unreachable) != 2 {
		t.Fatalf("%d networks leave by a gateway and %d do not, want 3 and 2", len(reachable), len(unreachable))
	}
	if got := physical.ReachableLocalNetworks(); !slices.Equal(got, reachable) {
		t.Errorf("reachable = %v, want %v", got, reachable)
	}
	if got := physical.UnreachableGateways(); !slices.Equal(got, unreachable) {
		t.Errorf("unreachable = %v, want %v", got, unreachable)
	}
}

// Equipment on Ethernet behind a router known only by its link-local address,
// while Wi-Fi carries the default route.
func behindALinkLocalRouter(gateway string, wifi ...netip.Prefix) Physical {
	addresses := map[uint64][]netip.Prefix{
		7:          append([]netip.Prefix{netip.MustParsePrefix("192.168.1.23/24")}, wifi...),
		8:          {netip.MustParsePrefix("fe80::2/64")},
		tunnelLUID: {netip.MustParsePrefix("10.8.1.2/32"), netip.MustParsePrefix("fe80::9/64")},
	}
	names := map[uint64]string{7: "Wi-Fi", 8: "Ethernet", tunnelLUID: "Verqis"}
	connected, linkLocal := adaptersOf(addresses, tunnelLUID, func(luid uint64) (LinkAdapter, bool) {
		return LinkAdapter{LUID: luid, Index: uint32(luid) + 10, Name: names[luid]}, true
	})
	return Physical{
		V4:        Gateway{LUID: 7, Index: 17, NextHop: netip.MustParseAddr("192.168.1.1")},
		Connected: connected,
		LinkLocal: linkLocal,
		LocalRoutes: []LocalRoute{
			{Network: netip.MustParsePrefix("fd42:20::/64"), Gateway: netip.MustParseAddr(gateway)},
		},
	}
}

func TestALinkLocalGatewayLeavesByTheOnlyAdapterOnALinkLocalAddress(t *testing.T) {
	physical := behindALinkLocalRouter("fe80::1")
	network := netip.MustParsePrefix("fd42:20::/64")

	if got := physical.ConnectedPrefixes(); slices.ContainsFunc(got, func(prefix netip.Prefix) bool { return prefix.Addr().IsLinkLocalUnicast() }) {
		t.Errorf("the bypass narrows to %v, a link-local subnet among them", got)
	}
	way, index, named, found := physical.ThroughGateway(network)
	if want := (Way{LUID: 8, NextHop: netip.MustParseAddr("fe80::1")}); !named || !found || way != want || index != 18 {
		t.Errorf("the network leaves by %+v on %d (named %v, found %v), want %+v on 18", way, index, named, found, want)
	}
	if got := physical.UnreachableGateways(); got != nil {
		t.Errorf("unreachable = %v, want none", got)
	}
}

func TestAGatewayThatIsNotLinkLocalLeavesByTheAdapterOnItsSubnet(t *testing.T) {
	physical := behindALinkLocalRouter("fd42:10::1", netip.MustParsePrefix("fd42:10::7/64"))

	way, index, named, found := physical.ThroughGateway(netip.MustParsePrefix("fd42:20::/64"))

	if want := (Way{LUID: 7, NextHop: netip.MustParseAddr("fd42:10::1")}); !named || !found || way != want || index != 17 {
		t.Errorf("the network leaves by %+v on %d (named %v, found %v), want %+v on 17", way, index, named, found, want)
	}
}

func TestALinkLocalGatewayWithoutAZoneAmongSeveralAdaptersIsLaidNowhere(t *testing.T) {
	physical := behindALinkLocalRouter("fe80::1", netip.MustParsePrefix("fe80::7/64"))

	if _, _, named, found := physical.ThroughGateway(netip.MustParsePrefix("fd42:20::/64")); !named || found {
		t.Errorf("named %v, found %v: two adapters cannot both be the gateway's", named, found)
	}
	if got := physical.UnreachableGateways(); !slices.Equal(got, physical.LocalRoutes) {
		t.Errorf("unreachable = %v, want the route", got)
	}
}

func TestAZoneNamesTheAdapterOfALinkLocalGatewayByNameOrIndex(t *testing.T) {
	for _, gateway := range []string{"fe80::1%Ethernet", "fe80::1%ethernet", "fe80::1%18"} {
		physical := behindALinkLocalRouter(gateway, netip.MustParsePrefix("fe80::7/64"))

		way, index, _, found := physical.ThroughGateway(netip.MustParsePrefix("fd42:20::/64"))
		if want := (Way{LUID: 8, NextHop: netip.MustParseAddr("fe80::1")}); !found || way != want || index != 18 {
			t.Errorf("%s leaves by %+v on %d (found %v), want %+v on 18", gateway, way, index, found, want)
		}
	}
	for _, gateway := range []string{"fe80::1%Verqis", "fe80::1%Bluetooth", "fe80::1%99"} {
		physical := behindALinkLocalRouter(gateway)

		if _, _, _, found := physical.ThroughGateway(netip.MustParsePrefix("fd42:20::/64")); found {
			t.Errorf("%s was found, though no adapter but the tunnel's goes by that zone", gateway)
		}
	}
}

func TestAZoneNamesTheAdapterSpelledSoOverOneDifferingInCase(t *testing.T) {
	lower, upper := LinkAdapter{LUID: 5, Index: 15, Name: "lan0"}, LinkAdapter{LUID: 6, Index: 16, Name: "LAN0"}
	for _, adapters := range [][]LinkAdapter{{lower, upper}, {upper, lower}} {
		physical := Physical{LinkLocal: adapters}
		for zone, want := range map[string]uint32{"lan0": 15, "LAN0": 16, "16": 16, "Lan0": 0} {
			_, index, found := physical.wayTo(netip.MustParseAddr("fe80::1%" + zone))
			if index != want || found != (want != 0) {
				t.Errorf("%%%s among %v is on %d (found %v), want %d", zone, adapters, index, found, want)
			}
		}
	}
}

func TestALinkLocalAddressComingUpIsAnotherNetwork(t *testing.T) {
	home := behindALinkLocalRouter("fe80::1")

	if home.SameSubnets(behindALinkLocalRouter("fe80::1", netip.MustParsePrefix("fe80::7/64"))) {
		t.Error("a second adapter on a link-local address was not read as another network")
	}
}
