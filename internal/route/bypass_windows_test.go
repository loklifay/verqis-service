package route

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"verqis-service/internal/jsonstore"
)

func gateways() Physical {
	return Physical{
		V4: Gateway{LUID: 11, Index: 4, NextHop: netip.MustParseAddr("192.168.1.1")},
		V6: Gateway{LUID: 22, Index: 6, NextHop: netip.MustParseAddr("fe80::1")},
	}
}

func TestEachFamilyIsRoutedTowardsItsOwnNextHop(t *testing.T) {
	entries, stranded := planBypass(gateways(), []netip.Prefix{
		netip.MustParsePrefix("5.8.0.0/16"),
		netip.MustParsePrefix("2a00:1148::/32"),
	})

	if len(stranded) != 0 {
		t.Fatalf("stranded = %v, want nothing", stranded)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %v, want both prefixes", entries)
	}
	if entries[0].luid != 11 || entries[0].nextHop != netip.MustParseAddr("192.168.1.1") {
		t.Errorf("the v4 range goes to %v via %v", entries[0].luid, entries[0].nextHop)
	}
	if entries[1].luid != 22 || entries[1].nextHop != netip.MustParseAddr("fe80::1") {
		t.Errorf("the v6 range goes to %v via %v", entries[1].luid, entries[1].nextHop)
	}
}

func TestAFamilyWithNoWayOutIsStrandedAndTheOtherStillGoes(t *testing.T) {
	physical := Physical{V4: gateways().V4}

	entries, stranded := planBypass(physical, []netip.Prefix{
		netip.MustParsePrefix("5.8.0.0/16"),
		netip.MustParsePrefix("2a00:1148::/32"),
	})

	if len(entries) != 1 || entries[0].luid != 11 {
		t.Fatalf("entries = %v, want the v4 range alone", entries)
	}
	if len(stranded) != 1 || stranded[0] != netip.MustParsePrefix("2a00:1148::/32") {
		t.Fatalf("stranded = %v, want the v6 range", stranded)
	}
}

func onLink(prefix string, luid uint64) ForeignRoute {
	return ForeignRoute{
		Prefix: netip.MustParsePrefix(prefix),
		Way:    Way{LUID: luid, NextHop: netip.IPv4Unspecified()},
	}
}

func TestARangeAnotherAdapterHoldsLeavesByThatAdapter(t *testing.T) {
	physical := gateways()
	physical.Routes = []ForeignRoute{
		onLink("192.168.1.0/24", 11),
		onLink("10.0.5.0/24", 33),
		onLink("10.0.0.0/8", 44),
	}

	entries, stranded := planBypass(physical, []netip.Prefix{
		netip.MustParsePrefix("10.0.5.0/24"),
		netip.MustParsePrefix("10.0.5.128/25"),
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
	})

	if len(stranded) != 0 || len(entries) != 4 {
		t.Fatalf("entries %v, stranded %v", entries, stranded)
	}
	unspecified := netip.IPv4Unspecified()
	for index, want := range []struct {
		luid    uint64
		nextHop netip.Addr
	}{
		{33, unspecified},
		{33, unspecified},
		{44, unspecified},
		{11, netip.MustParseAddr("192.168.1.1")},
	} {
		if uint64(entries[index].luid) != want.luid || entries[index].nextHop != want.nextHop {
			t.Errorf("%v goes to %v via %v, want %v via %v", entries[index].destination,
				entries[index].luid, entries[index].nextHop, want.luid, want.nextHop)
		}
	}
}

func TestAnExcludedRangeAnotherVPNCarriesStaysOnThatVPN(t *testing.T) {
	physical := gateways()
	physical.Routes = []ForeignRoute{onLink("100.68.0.0/16", 55)}

	entries, _ := planBypass(physical, []netip.Prefix{
		netip.MustParsePrefix("100.68.0.0/16"),
		netip.MustParsePrefix("100.68.3.4/32"),
	})

	for _, item := range entries {
		if item.luid != 55 || item.nextHop != netip.IPv4Unspecified() {
			t.Errorf("%v goes to %v via %v, want the other VPN's adapter",
				item.destination, item.luid, item.nextHop)
		}
	}
}

func TestARouteCarriesItsRangeWhereItsFamilyHasNoGateway(t *testing.T) {
	physical := Physical{
		V4: gateways().V4,
		Routes: []ForeignRoute{{
			Prefix: netip.MustParsePrefix("fd00:5::/64"),
			Way:    Way{LUID: 33, NextHop: netip.IPv6Unspecified()},
		}},
	}

	entries, stranded := planBypass(physical, []netip.Prefix{netip.MustParsePrefix("fd00:5::/64")})

	if len(stranded) != 0 || len(entries) != 1 || entries[0].luid != 33 {
		t.Errorf("entries %v, stranded %v; want the range on its adapter", entries, stranded)
	}
}

func TestAPrefixIsMaskedBeforeItBecomesARoute(t *testing.T) {
	entries, _ := planBypass(gateways(), []netip.Prefix{
		netip.MustParsePrefix("5.8.9.10/16"),
	})

	if len(entries) != 1 || entries[0].destination.String() != "5.8.0.0/16" {
		t.Fatalf("entries = %v, want 5.8.0.0/16", entries)
	}
}

func TestASetThatCouldNotBePlannedHoldsNothing(t *testing.T) {
	var bypass Bypass

	laid, stranded, err := bypass.Lay(Physical{}, []netip.Prefix{
		netip.MustParsePrefix("5.8.0.0/16"),
	}, nil)

	if laid != 0 || len(stranded) != 1 || err != nil {
		t.Fatalf("laid = %d, stranded = %v, err = %v; want none laid and the range stranded",
			laid, stranded, err)
	}
	if bypass.Count() != 0 {
		t.Fatalf("the set holds %d routes it never laid", bypass.Count())
	}
}

func TestALocalRangeOfAMissingFamilyIsNoFailure(t *testing.T) {
	physical := Physical{V4: gateways().V4}

	entries, stranded := planBypass(physical, []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("ff02::/16"),
	})

	if len(entries) != 1 || entries[0].destination.String() != "192.168.0.0/16" {
		t.Fatalf("entries = %v, want the v4 local network alone", entries)
	}
	if len(stranded) != 0 {
		t.Fatalf("stranded = %v, want nothing: a network without IPv6 has no such hosts", stranded)
	}
}

func TestAGlobalRangeInsideNoLocalScopeStillFails(t *testing.T) {
	if onLinkScope(netip.MustParsePrefix("2000::/3")) || onLinkScope(netip.MustParsePrefix("fc00::/6")) {
		t.Fatal("a range reaching past the local scopes was taken for one")
	}
}

func TestTheRecordGivesBackTheSetItWasWrittenFrom(t *testing.T) {
	entries, _ := planBypass(gateways(), []netip.Prefix{
		netip.MustParsePrefix("5.8.0.0/16"),
		netip.MustParsePrefix("2a00:1148::/32"),
		netip.MustParsePrefix("31.13.0.0/16"),
	})

	ways := recordOf(entries)
	if len(ways) != 2 {
		t.Errorf("%d ways recorded, want one per way out", len(ways))
	}
	back := entriesOf(ways)
	for _, item := range entries {
		if !slices.Contains(back, item) {
			t.Errorf("%v did not come back from the record", item)
		}
	}
}

func TestALeftoverRecordIsTakenBackOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass.json")
	entries, _ := planBypass(gateways(), []netip.Prefix{netip.MustParsePrefix("5.8.0.0/16")})
	if err := jsonstore.Save(path, recordOf(entries)); err != nil {
		t.Fatal(err)
	}
	var bypass Bypass
	bypass.RecordIn(path)

	bypass.ClearLeftover()

	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("the record outlived the routes it named")
	}
}

func TestOnlyTheDifferenceOfTwoSetsMoves(t *testing.T) {
	held, _ := planBypass(gateways(), []netip.Prefix{
		netip.MustParsePrefix("5.8.0.0/16"),
		netip.MustParsePrefix("77.88.8.8/32"),
	})
	wanted, _ := planBypass(gateways(), []netip.Prefix{
		netip.MustParsePrefix("5.8.0.0/16"),
		netip.MustParsePrefix("77.88.8.1/32"),
	})

	fresh, stale := Difference(held, wanted)

	if len(fresh) != 1 || fresh[0].destination != netip.MustParsePrefix("77.88.8.1/32") {
		t.Errorf("fresh = %v, want the new resolver alone", fresh)
	}
	if len(stale) != 1 || stale[0].destination != netip.MustParsePrefix("77.88.8.8/32") {
		t.Errorf("stale = %v, want the old resolver alone", stale)
	}
}

func TestANetworkBehindARouterIsLaidTowardsItsGateway(t *testing.T) {
	entries, stranded := planBypass(behindARouter(), []netip.Prefix{netip.MustParsePrefix("10.50.0.0/16")})

	want := entry{
		destination: netip.MustParsePrefix("10.50.0.0/16"),
		luid:        6,
		nextHop:     netip.MustParseAddr("192.168.10.1"),
	}
	if len(entries) != 1 || entries[0] != want || len(stranded) != 0 {
		t.Errorf("entries = %v, stranded %v; want %v alone", entries, stranded, want)
	}
}

// A site inside a network whose gateway is out of reach goes the way it would
// with no local route at all.
func TestASiteInsideANetworkWhoseGatewayIsUnreachableLeavesByTheDefaultRoute(t *testing.T) {
	physical := gateways()
	physical.LocalRoutes = []LocalRoute{
		{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: netip.MustParseAddr("172.31.0.1")},
	}

	entries, stranded := planBypass(physical, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.50.1.0/24"),
	})

	want := []entry{
		{destination: netip.MustParsePrefix("10.0.0.0/8"), luid: 11, nextHop: netip.MustParseAddr("192.168.1.1")},
		{destination: netip.MustParsePrefix("10.50.1.0/24"), luid: 11, nextHop: netip.MustParseAddr("192.168.1.1")},
	}
	if !slices.Equal(entries, want) || len(stranded) != 0 {
		t.Errorf("entries = %v, stranded %v; want %v, the way of the default route", entries, stranded, want)
	}
}
