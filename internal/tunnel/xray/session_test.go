package xray

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"verqis-service/internal/route"
)

func TestTheAdapterHasNoIPv6WhenTheFamilyLeavesTheTunnel(t *testing.T) {
	plan := planFor(&Config{IPv6: IPv6Bypassed}, true)

	for _, prefix := range append(plan.Addresses, plan.Routes...) {
		if prefix.Addr().Is6() {
			t.Errorf("%v is laid on the adapter, want IPv6 left to the network", prefix)
		}
	}
}

func TestAnAdapterTheKernelKeepsIPv6OffGetsNoAddressOfIt(t *testing.T) {
	plan := planFor(&Config{
		IPv6: IPv6Tunneled,
		DNS:  []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")},
	}, false)

	if len(plan.Addresses) != 1 || !plan.Addresses[0].Addr().Is4() {
		t.Errorf("addresses = %v, want the IPv4 one alone", plan.Addresses)
	}
	if len(plan.DNS) != 1 || !plan.DNS[0].Is4() {
		t.Errorf("resolvers = %v, want the IPv4 one alone", plan.DNS)
	}
	if !slices.ContainsFunc(plan.Routes, func(prefix netip.Prefix) bool { return prefix.Addr().Is6() }) {
		t.Errorf("routes = %v, want the IPv6 ones kept for the adapter to refuse", plan.Routes)
	}
}

func TestARefusedFamilyStillRoutesIntoTheAdapter(t *testing.T) {
	plan := planFor(&Config{IPv6: IPv6Refused}, true)

	global := netip.MustParsePrefix("2000::/3")
	found := false
	for _, prefix := range plan.Routes {
		found = found || prefix == global
	}
	if !found {
		t.Errorf("routes = %v, want 2000::/3 so the stack can refuse it", plan.Routes)
	}
}

func TestAnotherServerKeepsTheAdapterUnlessItIsLaidOtherwise(t *testing.T) {
	running := &Config{
		Endpoint: netip.MustParseAddr("203.0.113.1"),
		DNS:      []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		MTU:      1280,
	}
	for _, test := range []struct {
		name string
		next Config
		same bool
	}{
		{"another address and resolvers", Config{
			Endpoint: netip.MustParseAddr("198.51.100.7"),
			DNS:      []netip.Addr{netip.MustParseAddr("8.8.8.8")},
			MTU:      1280,
		}, true},
		{"another MTU", Config{Endpoint: running.Endpoint, DNS: running.DNS, MTU: 1420}, false},
		{"routes of its own", Config{
			Endpoint: running.Endpoint, DNS: running.DNS, MTU: 1280,
			Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		}, false},
		{"a first hop", Config{
			Endpoint: running.Endpoint, DNS: running.DNS, MTU: 1280,
			Hop: func(route.Physical) (Hop, error) { return nil, nil },
		}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if same := sameAdapter(running, &test.next); same != test.same {
				t.Errorf("the adapter stays: %v, want %v", same, test.same)
			}
		})
	}
}

// Wintun comes up at 65535, and the stack drops whatever exceeds its own size:
// a large ClientHello never left (upstream #3387).
func TestTheAdapterTakesTheSizeOfTheStack(t *testing.T) {
	plan := planFor(&Config{MTU: 1376}, true)

	if plan.MTU != 1376 {
		t.Errorf("plan MTU = %d, want the stack's 1376", plan.MTU)
	}
}

// Behind a first hop the server is reached through the hop's door, so a family
// the machine has no way out for does not keep the session from rising.
func TestAChainedServerOfAFamilyWithNoUplinkTakesTheOneThereIs(t *testing.T) {
	physical := route.Physical{V4: route.Gateway{LUID: 1, Index: 4}}
	hop := func(route.Physical) (Hop, error) { return nil, nil }
	server := netip.MustParseAddr("2001:db8::7")

	index, err := uplinkIndexFor(&Config{Endpoint: server, Hop: hop}, physical)
	if err != nil || index != 4 {
		t.Errorf("chained: interface %d, %v; want the IPv4 uplink", index, err)
	}
	if _, err := uplinkIndexFor(&Config{Endpoint: server, Beside: 9}, physical); err == nil {
		t.Error("straight: a server of a family with no uplink was given one")
	}
}

// The IPv6 default route went with the network and another adapter still holds the server.
func TestAServerANarrowerRouteHoldsLeavesByItWithNoDefaultRouteOfItsFamily(t *testing.T) {
	server := netip.MustParseAddr("2001:db8::7")
	physical := route.Physical{
		V4: route.Gateway{LUID: 1, Index: 4},
		Routes: []route.ForeignRoute{{
			Prefix: netip.PrefixFrom(server, 128),
			Way:    route.Way{LUID: 3, NextHop: netip.MustParseAddr("fe80::1")},
			Index:  9,
		}},
	}

	way, err := wayFor(&Config{Endpoint: server}, physical)
	if err != nil || way.index != 9 {
		t.Fatalf("leaves by %+v, %v; want the adapter whose route holds the server", way, err)
	}
	if got := way.indexFor("198.51.100.9:443"); got != 4 {
		t.Errorf("an IPv4 dial leaves by %d, want the IPv4 uplink", got)
	}
}

type countedHop struct{}

func (*countedHop) Rebind(route.Physical) error { return nil }

func (*countedHop) Close() {}

func TestOnlyAnotherFirstHopIsRaisedBesideTheRunningOne(t *testing.T) {
	raised := 0
	hopOf := func(route.Physical) (Hop, error) {
		raised++
		return &countedHop{}, nil
	}
	session := &Session{config: &Config{Hop: hopOf, HopIdentity: []byte(`{"hostName":"a"}`)}}

	same, moves, err := session.nextHop(&Config{Hop: hopOf, HopIdentity: []byte(`{"hostName":"a"}`)})
	if err != nil || same != nil || moves {
		t.Errorf("the same hop: %v, moves %v, %v", same, moves, err)
	}
	other, moves, err := session.nextHop(&Config{Hop: hopOf, HopIdentity: []byte(`{"hostName":"b"}`)})
	if err != nil || other == nil || !moves {
		t.Errorf("another hop: %v, moves %v, %v", other, moves, err)
	}
	if raised != 1 {
		t.Errorf("raised %d hops, want one", raised)
	}
}

func TestAChainComesAndGoesUnderTheRunningAdapter(t *testing.T) {
	hopOf := func(route.Physical) (Hop, error) { return &countedHop{}, nil }
	straight := &Session{config: &Config{}}
	if hop, moves, err := straight.nextHop(&Config{Hop: hopOf, HopIdentity: []byte("a")}); err != nil || hop == nil || !moves {
		t.Errorf("a chain coming: %v, moves %v, %v", hop, moves, err)
	}
	chained := &Session{config: &Config{Hop: hopOf, HopIdentity: []byte("a")}}
	if hop, moves, err := chained.nextHop(&Config{}); err != nil || hop != nil || !moves {
		t.Errorf("a chain going: %v, moves %v, %v", hop, moves, err)
	}
	if hop, moves, err := straight.nextHop(&Config{}); err != nil || hop != nil || moves {
		t.Errorf("straight still: %v, moves %v, %v", hop, moves, err)
	}
}

func TestAHopThatDoesNotRiseAsksForAStart(t *testing.T) {
	session := &Session{config: &Config{HopIdentity: []byte("a")}}
	_, _, err := session.nextHop(&Config{
		Hop:         func(route.Physical) (Hop, error) { return nil, errors.New("refused") },
		HopIdentity: []byte("b"),
	})
	if !errors.Is(err, ErrNeedsRestart) {
		t.Errorf("got %v", err)
	}
}

// The running server is straight IPv4, the next is IPv6 behind an IPv4 first
// hop on a network with no IPv6, and then the same server without the hop.
func TestAReloadTakesTheWayOfTheNextFirstHop(t *testing.T) {
	physical := route.Physical{V4: route.Gateway{LUID: 1, Index: 4}}
	hop := func(route.Physical) (Hop, error) { return nil, nil }
	straight := &Config{Endpoint: netip.MustParseAddr("203.0.113.1")}
	chained := &Config{Endpoint: netip.MustParseAddr("2001:db8::7"), Hop: hop}
	unchained := &Config{Endpoint: chained.Endpoint}

	if !wayMoves(straight, chained) {
		t.Error("another server keeps the way")
	}
	if way, err := wayFor(chained, physical); err != nil || way.index != 4 {
		t.Errorf("chained: %+v, %v; want the IPv4 uplink", way, err)
	}
	if !wayMoves(chained, unchained) {
		t.Error("a first hop that went keeps the way at the same address")
	}
	if _, err := wayFor(unchained, physical); err == nil {
		t.Error("straight: a server of a family with no uplink was given one")
	}
}

func TestADialOfTheOtherFamilyLeavesByThatFamilysUplink(t *testing.T) {
	physical := route.Physical{V4: route.Gateway{LUID: 1, Index: 7}, V6: route.Gateway{LUID: 2, Index: 12}}
	for _, test := range []struct {
		server netip.Addr
		index  uint32
		want   map[string]uint32
	}{
		{netip.MustParseAddr("203.0.113.1"), 7, map[string]uint32{
			"203.0.113.1:443": 7, "198.51.100.9:443": 7, "[2001:db8::9]:443": 12, "example.com:443": 7,
		}},
		{netip.MustParseAddr("2001:db8::1"), 12, map[string]uint32{
			"[2001:db8::1]:443": 12, "[2001:db8::9]:443": 12, "198.51.100.9:443": 7, "[::ffff:198.51.100.9]:443": 7,
		}},
	} {
		way := wayOut(test.index, physical, nil, test.server)
		for address, want := range test.want {
			if got := way.indexFor(address); got != want {
				t.Errorf("server %v: %s leaves by %d, want %d", test.server, address, got, want)
			}
		}
	}
}

func TestADialOfAFamilyWithNoUplinkKeepsTheServersWay(t *testing.T) {
	way := wayOut(7, route.Physical{V4: route.Gateway{LUID: 1, Index: 7}}, nil, netip.MustParseAddr("203.0.113.1"))

	if got := way.indexFor("[2001:db8::9]:443"); got != 7 {
		t.Errorf("leaves by %d, want 7", got)
	}
}

func TestAMoveReadInPartKeepsTheFamilyThatWouldNotRead(t *testing.T) {
	v4 := func(index uint32) route.Gateway { return route.Gateway{LUID: uint64(index), Index: index} }
	reads := []route.Physical{
		{V4: v4(7), Unread: route.UnreadV6},
		{V4: v4(7), V6: v4(12)},
		{V4: v4(8), Unread: route.UnreadV6},
		{V4: v4(8)},
	}
	server := netip.MustParseAddr("203.0.113.1")
	uplink := &binding{}
	uplink.point(wayOut(7, route.Physical{V4: v4(7), V6: v4(9)}, nil, server))
	session := &Session{adapter: &route.Adapter{}, uplink: uplink, config: &Config{}}
	session.readNetwork = func(uint64) (route.Physical, error) {
		read := reads[0]
		reads = reads[1:]
		return read, nil
	}

	for _, want := range []struct {
		about  string
		v4, v6 uint32
		whole  bool
	}{
		{"IPv6 unread", 7, 9, false},
		{"all read", 7, 12, true},
		{"IPv4 moved, IPv6 unread", 8, 12, false},
		{"IPv6 gone", 8, 8, true},
	} {
		err := session.Rebind(server)
		if whole := err == nil; whole != want.whole {
			t.Errorf("%s: the move answered %v", want.about, err)
		}
		way := uplink.pointed()
		if v4, v6 := way.indexFor("198.51.100.9:443"), way.indexFor("[2001:db8::9]:443"); v4 != want.v4 || v6 != want.v6 {
			t.Errorf("%s: IPv4 leaves by %d and IPv6 by %d, want %d and %d", want.about, v4, v6, want.v4, want.v6)
		}
	}
}

func TestAnAdapterWithoutIPv6IsOfferedOnlyItsIPv4Resolvers(t *testing.T) {
	mixed := []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("1.1.1.1")}

	if got := usableResolvers(mixed, false); len(got) != 1 || got[0] != mixed[1] {
		t.Errorf("resolvers = %v, want the IPv4 one alone", got)
	}
	if got := usableResolvers(mixed, true); len(got) != 2 {
		t.Errorf("resolvers = %v, want both", got)
	}
}
