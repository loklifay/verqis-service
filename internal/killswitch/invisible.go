package killswitch

import (
	"fmt"
	"net/netip"
)

// planInvisible refuses what the local network opens toward the machine and names what
// still comes in: the tunnel, the machine itself, the replies the link needs and the ports
// the client opened on purpose. Inbound alone: the ALE layer judges a flow when it is made.
func planInvisible(tunnelLUID uint64, localNetworks []netip.Prefix, ports []uint16) []blockFilter {
	filters := make([]blockFilter, 0, 16)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		networks := ofFamily(validPrefixes(localNetworks...), family)
		if len(networks) == 0 {
			continue
		}
		filters = append(filters,
			blockFilter{
				Name:     fmt.Sprintf("Verqis: refuse what the local network opens (%s)", family),
				Family:   family,
				Inbound:  true,
				Weight:   weightBlockEverything,
				Match:    matchNetwork,
				Networks: networks,
			},
			blockFilter{
				Name:    fmt.Sprintf("Verqis: permit loopback (%s, inbound)", family),
				Family:  family,
				Inbound: true,
				Permit:  true,
				Weight:  weightPermitLoopback,
				Match:   matchLocalTraffic,
			},
		)
		// The tunnel's own subnet is private too, its peers reach the machine through the adapter.
		if tunnelLUID != 0 {
			filters = append(filters, blockFilter{
				Name:    fmt.Sprintf("Verqis: permit the tunnel adapter (%s, inbound)", family),
				Family:  family,
				Inbound: true,
				Permit:  true,
				Weight:  weightPermitTunnel,
				Match:   matchTunnel,
				Tunnel:  tunnelLUID,
			})
		}
		if len(ports) > 0 {
			filters = append(filters, blockFilter{
				Name:    fmt.Sprintf("Verqis: permit %d ports opened to the local network (%s)", len(ports), family),
				Family:  family,
				Inbound: true,
				Permit:  true,
				Weight:  weightPermitPort,
				Match:   matchLocalPorts,
				Ports:   ports,
			})
		}
		if family == familyV4 {
			filters = append(filters, blockFilter{
				Name:    "Verqis: permit DHCP (inbound)",
				Family:  family,
				Inbound: true,
				Permit:  true,
				Weight:  weightPermitDHCP,
				Match:   matchDHCP,
			}, dhcpServerPermit(true))
			continue
		}
		filters = append(filters, blockFilter{
			Name:    "Verqis: permit DHCPv6 (inbound)",
			Family:  family,
			Inbound: true,
			Permit:  true,
			Weight:  weightPermitDHCP,
			Match:   matchDHCPv6,
		})
		filters = append(filters, ndpFilters(true)...)
	}
	return filters
}
