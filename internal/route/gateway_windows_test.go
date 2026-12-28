package route

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/netstate"
)

func TestOnlyRoutesAnotherAdapterHoldsAreFollowed(t *testing.T) {
	own := entry{
		destination: netip.MustParsePrefix("5.8.0.0/16"),
		luid:        winipcfg.LUID(11),
		nextHop:     netip.MustParseAddr("192.168.1.1"),
	}
	route := func(prefix string, luid uint64, nextHop string) ForeignRoute {
		return ForeignRoute{
			Prefix: netip.MustParsePrefix(prefix),
			Way:    Way{LUID: luid, NextHop: netip.MustParseAddr(nextHop)},
		}
	}
	netbird := route("100.68.0.0/16", 55, "0.0.0.0")
	apipa := route("169.254.0.0/16", 77, "0.0.0.0")
	lan := route("192.168.1.0/24", 11, "0.0.0.0")

	kept := keepForeign([]ForeignRoute{
		route("0.0.0.0/0", 11, "192.168.1.1"),
		route("10.8.1.0/24", tunnelLUID, "0.0.0.0"),
		route("10.20.0.0/16", 66, "0.0.0.0"),
		route("5.8.0.0/16", 11, "192.168.1.1"),
		route("127.0.0.0/8", 11, "0.0.0.0"),
		route("fe80::/64", 11, "::"),
		route("224.0.0.0/4", 11, "0.0.0.0"),
		route("255.255.255.255/32", 11, "0.0.0.0"),
		lan,
		netbird,
		apipa,
	}, tunnelLUID,
		func(luid uint64) bool { return luid != 66 },
		func(item entry) bool { return item == own },
	)

	if len(kept) != 3 || kept[0] != netbird || kept[1] != apipa || kept[2] != lan {
		t.Fatalf("kept %v, want the other VPN's, the APIPA link's and the LAN's routes alone", kept)
	}
}

// twoDefaultRoutes reads the machine of #3534: Ethernet to a router without WAN
// at 25, Wi-Fi at 35, both up, with NLM answering [internet].
func twoDefaultRoutes(t *testing.T, internet map[uint64]netstate.Reach) tables {
	t.Helper()
	read := tables{
		interfaces: map[uint64]*winipcfg.MibIfRow2{},
		families:   map[winipcfg.AddressFamily]familyTables{},
		internet:   internet,
	}
	each := familyTables{metrics: map[winipcfg.LUID]uint32{}}
	for _, luid := range []uint64{7, 9} {
		row := winipcfg.MibIPforwardRow2{InterfaceLUID: winipcfg.LUID(luid), InterfaceIndex: uint32(luid)}
		if err := row.DestinationPrefix.SetPrefix(netip.MustParsePrefix("0.0.0.0/0")); err != nil {
			t.Fatal(err)
		}
		each.routes = append(each.routes, row)
		read.interfaces[luid] = &winipcfg.MibIfRow2{InterfaceLUID: winipcfg.LUID(luid), OperStatus: winipcfg.IfOperStatusUp}
	}
	each.metrics[7], each.metrics[9] = 25, 35
	read.families[familyV4] = each
	return read
}

func TestAWayOutIsTakenForReachingTheInternetOnlyByItsOwnFamily(t *testing.T) {
	for _, c := range []struct {
		name     string
		internet map[uint64]netstate.Reach
		want     uint64
	}{
		{"IPv4 internet through Wi-Fi", map[uint64]netstate.Reach{9: {V4: true}}, 9},
		{"IPv6 internet alone through Wi-Fi", map[uint64]netstate.Reach{9: {V6: true}}, 7},
		{"no internet anywhere", map[uint64]netstate.Reach{}, 7},
		{"NLM did not answer", nil, 7},
	} {
		gateway, err := twoDefaultRoutes(t, c.internet).gateway(familyV4, tunnelLUID)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if gateway.LUID != c.want {
			t.Errorf("%s: left by %#x, want %#x", c.name, gateway.LUID, c.want)
		}
	}
}

// pppoeDefaultRoutes reads a PPPoE line with the provider's local network beside it:
// Ethernet has the lower interface metric and a gateway, PPP the lower sum and none.
func pppoeDefaultRoutes(t *testing.T) tables {
	t.Helper()
	read := tables{
		interfaces: map[uint64]*winipcfg.MibIfRow2{},
		families:   map[winipcfg.AddressFamily]familyTables{},
	}
	each := familyTables{metrics: map[winipcfg.LUID]uint32{7: 5, 23: 50}}
	for _, way := range []struct {
		luid    uint64
		nextHop string
		metric  uint32
	}{{7, "10.80.0.1", 256}, {23, "0.0.0.0", 1}} {
		row := winipcfg.MibIPforwardRow2{InterfaceLUID: winipcfg.LUID(way.luid), InterfaceIndex: uint32(way.luid), Metric: way.metric}
		if err := row.DestinationPrefix.SetPrefix(netip.MustParsePrefix("0.0.0.0/0")); err != nil {
			t.Fatal(err)
		}
		if err := row.NextHop.SetAddr(netip.MustParseAddr(way.nextHop)); err != nil {
			t.Fatal(err)
		}
		each.routes = append(each.routes, row)
		read.interfaces[way.luid] = &winipcfg.MibIfRow2{InterfaceLUID: winipcfg.LUID(way.luid), OperStatus: winipcfg.IfOperStatusUp}
	}
	read.families[familyV4] = each
	return read
}

func TestAPointToPointLinkWinsByTheSumOfItsMetricsWithoutAGateway(t *testing.T) {
	gateway, err := pppoeDefaultRoutes(t).gateway(familyV4, tunnelLUID)
	if err != nil {
		t.Fatal(err)
	}

	if gateway.LUID != 23 || gateway.Metric != 51 {
		t.Errorf("left by %#x at %d, want PPP at 1+50 over Ethernet at 256+5", gateway.LUID, gateway.Metric)
	}
	if !gateway.Found() || !gateway.NextHop.IsUnspecified() {
		t.Errorf("next hop %v, found %v: want an on-link way out", gateway.NextHop, gateway.Found())
	}
}

func TestAnUplinkCarriesTheNarrowerOfItsTwoMTUs(t *testing.T) {
	for _, c := range []struct {
		link, network, want uint32
	}{
		{link: 1500, network: 1500, want: 1500},
		{link: 1500, network: 1400, want: 1400},
		{link: 1400, network: 1500, want: 1400},
		{link: 1500, network: 0, want: 1500},
		{link: 0, network: 1400, want: 1400},
		{link: 1500, network: ^uint32(0), want: 1500},
	} {
		if got := CarriedMTU(c.link, c.network); got != c.want {
			t.Errorf("link %d, network %d: MTU %d, want %d", c.link, c.network, got, c.want)
		}
	}
}
