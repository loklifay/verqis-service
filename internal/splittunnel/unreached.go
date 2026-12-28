package splittunnel

import (
	"net/netip"
	"slices"

	"verqis-service/internal/route"
)

// driverLocal are the destinations the driver leaves a split program's
// connection alone for (`LocalAddress` in its callouts.cpp). For any other it
// hands the program the physical interface's address, and Windows sends only by it.
var driverLocal = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/24"),
	netip.MustParsePrefix("239.0.0.0/8"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("fd00::/8"),
}

// fullTunnelBits: a route wider than this is a whole-internet VPN's, and
// leaving it is what splitting a program off asks for.
const fullTunnelBits = 8

// Unreached are the adapters, [own] aside, holding networks a program in the
// list cannot reach: anything outside [driverLocal] not on [physical]'s own
// interfaces.
func Unreached(
	physical route.Physical, interfaces []route.Interface, own func(route.Interface) bool,
) []route.Interface {
	holding := map[uint64]bool{}
	for _, held := range physical.Routes {
		if held.LUID == physical.V4.LUID || held.LUID == physical.V6.LUID ||
			held.Prefix.Bits() < fullTunnelBits || isDriverLocal(held.Prefix) {
			continue
		}
		holding[held.LUID] = true
	}
	found := []route.Interface{}
	for _, entry := range interfaces {
		if holding[entry.LUID] && !own(entry) {
			found = append(found, entry)
		}
	}
	return found
}

func isDriverLocal(prefix netip.Prefix) bool {
	return slices.ContainsFunc(driverLocal, func(scope netip.Prefix) bool {
		return scope.Bits() <= prefix.Bits() && scope.Contains(prefix.Addr())
	})
}
