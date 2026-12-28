package killswitch

import (
	"fmt"
	"net/netip"
)

// discoveryGroups are where a program asks the link who is there: link-local
// multicast (mDNS, LLMNR), SSDP and WS-Discovery, and their IPv6 scopes.
var discoveryGroups = []netip.Prefix{
	netip.MustParsePrefix("224.0.0.0/24"),
	netip.MustParsePrefix("239.255.255.250/32"),
	netip.MustParsePrefix("ff02::/16"),
	netip.MustParsePrefix("ff05::c/128"),
}

// planDiscovery keeps discovery off the tunnel's interface. Windows hands a socket without
// IP_MULTICAST_IF an interface no route or metric decides, the tunnel's among them. UDP alone.
func planDiscovery(tunnelLUID uint64) []blockFilter {
	filters := make([]blockFilter, 0, 2)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		filters = append(filters, blockFilter{
			Name:     fmt.Sprintf("Verqis: keep discovery off the tunnel (%s)", family),
			Family:   family,
			Weight:   weightRefuse,
			Match:    matchDiscovery,
			Tunnel:   tunnelLUID,
			Networks: ofFamily(discoveryGroups, family),
		})
	}
	return filters
}
