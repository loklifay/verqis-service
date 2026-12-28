package route

import (
	"net/netip"
	"testing"
)

func notOwn(Interface) bool { return false }

func routesOn(t *testing.T, index uint32, destinations ...string) []Route {
	t.Helper()
	found := make([]Route, 0, len(destinations))
	for _, destination := range destinations {
		found = append(found, Route{Destination: mustPrefix(t, destination), Index: index})
	}
	return found
}

// WARP routes the public space in pieces around its endpoint and the private
// ranges, each longer than a full tunnel's `/0`.
func TestSplitRoutesOverThePublicSpaceAreACapture(t *testing.T) {
	interfaces := []Interface{
		{Name: "Ethernet 2", Index: 15, State: "up"},
		{Name: "CloudflareWARP", Description: "Cloudflare WARP Interface Tunnel", Index: 20, State: "up"},
	}
	routes := append(routesOn(t, 15, "0.0.0.0/0", "192.168.0.0/24"),
		routesOn(t, 20,
			"0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4",
			"32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/9", "193.0.0.0/8",
			"194.0.0.0/7", "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4",
			"2000::/4", "3000::/4",
		)...)

	found := Captures(interfaces, routes, notOwn)

	if len(found) != 1 {
		t.Fatalf("found %+v", found)
	}
	capture := found[0]
	if capture.Name != "CloudflareWARP" || capture.Index != 20 {
		t.Errorf("the capture is %+v", capture)
	}
	if !capture.IPv4 || !capture.IPv6 {
		t.Errorf("the families are IPv4 %v, IPv6 %v", capture.IPv4, capture.IPv6)
	}
}

// OpenVPN and wg-quick without a table of their own lay the two halves instead.
func TestTheTwoHalvesOfTheSpaceAreACapture(t *testing.T) {
	interfaces := []Interface{{Name: "OpenVPN TAP", Index: 9, State: "up"}}
	routes := routesOn(t, 9, "0.0.0.0/1", "128.0.0.0/1")

	found := Captures(interfaces, routes, notOwn)

	if len(found) != 1 || !found[0].IPv4 || found[0].IPv6 {
		t.Errorf("found %+v", found)
	}
}

// Radmin VPN: a default route it never wins with, and one `/8` of its own.
func TestADefaultRouteAndOneNetworkAreNotACapture(t *testing.T) {
	interfaces := []Interface{{Name: "Radmin VPN", Index: 11, State: "up"}}
	routes := routesOn(t, 11, "0.0.0.0/0", "26.0.0.0/8", "26.146.124.118/32")

	if found := Captures(interfaces, routes, notOwn); len(found) != 0 {
		t.Errorf("found %+v", found)
	}
}

func TestAQuarterOfTheSpaceIsNotMost(t *testing.T) {
	interfaces := []Interface{{Name: "Office", Index: 4, State: "up"}}
	routes := routesOn(t, 4, "64.0.0.0/2")

	if found := Captures(interfaces, routes, notOwn); len(found) != 0 {
		t.Errorf("found %+v", found)
	}
}

func TestOverlappingRoutesCoverTheirSpaceOnce(t *testing.T) {
	interfaces := []Interface{{Name: "Office", Index: 4, State: "up"}}
	routes := routesOn(t, 4, "64.0.0.0/2", "64.0.0.0/3", "96.0.0.0/3", "2000::/5", "2000::/5", "2000::/5")

	if found := Captures(interfaces, routes, notOwn); len(found) != 0 {
		t.Errorf("found %+v", found)
	}
}

func TestPrivateRangesAreNotACapture(t *testing.T) {
	interfaces := []Interface{{Name: "vEthernet", Index: 30, State: "up"}}
	routes := routesOn(t, 30, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fd00::/8")

	if found := Captures(interfaces, routes, notOwn); len(found) != 0 {
		t.Errorf("found %+v", found)
	}
}

func TestOwnAndDownAdaptersAreLeftOut(t *testing.T) {
	interfaces := []Interface{
		{Name: "Verqis", Index: 12, State: "up"},
		{Name: "Stale", Index: 13, State: "down"},
	}
	routes := append(routesOn(t, 12, "0.0.0.0/1", "128.0.0.0/1"),
		routesOn(t, 13, "0.0.0.0/1", "128.0.0.0/1")...)
	own := func(entry Interface) bool { return entry.Name == "Verqis" }

	if found := Captures(interfaces, routes, own); len(found) != 0 {
		t.Errorf("found %+v", found)
	}
}

// A table of thousands of routes is mostly the own tunnel's and other adapters'
// that were never in question. Grouping them only to drop them costs every status.
func TestRoutesOfAdaptersLeftOutAreNotGrouped(t *testing.T) {
	interfaces := []Interface{
		{Name: "OpenVPN TAP", Index: 9, State: "up"},
		{Name: "Verqis", Index: 12, State: "up"},
		{Name: "Stale", Index: 13, State: "down"},
	}
	capture := routesOn(t, 9, "0.0.0.0/1", "128.0.0.0/1")
	crowded := capture
	for index := range 1000 {
		for _, adapter := range []uint32{12, 13} {
			crowded = append(crowded, Route{
				Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(index >> 8), byte(index), 0}), 24),
				Index:       adapter,
			})
		}
	}
	own := func(entry Interface) bool { return entry.Name == "Verqis" }

	lean := testing.AllocsPerRun(10, func() { Captures(interfaces, capture, own) })
	heavy := testing.AllocsPerRun(10, func() { Captures(interfaces, crowded, own) })
	if heavy != lean {
		t.Errorf("routes of the adapters left out cost %v allocations over %v", heavy, lean)
	}
	if found := Captures(interfaces, crowded, own); len(found) != 1 || found[0].Index != 9 {
		t.Errorf("found %+v", found)
	}
}

func TestLoopbackResolversNameTheirAdapters(t *testing.T) {
	interfaces := []Interface{
		{Name: "Ethernet 2", State: "up", Resolvers: []netip.Addr{netip.MustParseAddr("127.0.2.2")}},
		{Name: "Wi-Fi", State: "up", Resolvers: []netip.Addr{netip.MustParseAddr("::1")}},
		{Name: "Office", State: "up", Resolvers: []netip.Addr{netip.MustParseAddr("192.168.1.1")}},
		{Name: "Verqis", State: "up", Resolvers: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		{Name: "Asleep", State: "down", Resolvers: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
	}
	own := func(entry Interface) bool { return entry.Name == "Verqis" }

	found := LoopbackResolvers(interfaces, own)

	if len(found) != 2 || found[0] != "Ethernet 2" || found[1] != "Wi-Fi" {
		t.Errorf("found %v", found)
	}
}
