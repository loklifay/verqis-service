package killswitch

import (
	"fmt"
	"net/netip"
)

// planGate blocks connections on the tunnel's interface and names what may still use it:
// this service and the addresses rules route into the tunnel. The chosen programs need
// no permit, the split tunnel driver's own is weighed above anything here.
func planGate(tunnelLUID uint64, permitted []netip.Prefix) []blockFilter {
	filters := make([]blockFilter, 0, 6)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		filters = append(filters,
			blockFilter{
				Name:   fmt.Sprintf("Verqis: keep unchosen programs off the tunnel (%s)", family),
				Family: family,
				Weight: weightBlockEverything,
				Match:  matchTunnel,
				Tunnel: tunnelLUID,
			},
			blockFilter{
				Name:   fmt.Sprintf("Verqis: permit the service on the tunnel (%s)", family),
				Family: family,
				Permit: true,
				Weight: weightPermitOwnService,
				Match:  matchOwnService,
			},
			// The service's resolver listens on the tunnel's own address.
			blockFilter{
				Name:   fmt.Sprintf("Verqis: permit what never leaves the machine (%s)", family),
				Family: family,
				Permit: true,
				Weight: weightPermitLoopback,
				Match:  matchLocalTraffic,
			},
		)
		filters = append(filters, gatePermits(permitted, family)...)
	}
	return filters
}

// gateStands answers whether a gate started with [luid] and [destinations] is already
// what one with [asked] would lay. What answers opened since is in it either way.
func gateStands(running bool, luid uint64, destinations []netip.Prefix, askedLUID uint64, asked []netip.Prefix) bool {
	if !running || luid != askedLUID || len(destinations) != len(asked) {
		return false
	}
	held := make(map[netip.Prefix]struct{}, len(destinations))
	for _, destination := range destinations {
		held[destination] = struct{}{}
	}
	for _, destination := range asked {
		if _, ok := held[destination]; !ok {
			return false
		}
	}
	return true
}

// retained is what of [answered] the routes [standing] still need, and whether
// anything was dropped.
func retained(answered map[netip.Prefix]struct{}, standing []netip.Prefix) (map[netip.Prefix]struct{}, bool) {
	kept := make(map[netip.Prefix]struct{}, len(answered))
	for _, destination := range standing {
		if _, open := answered[destination]; open {
			kept[destination] = struct{}{}
		}
	}
	return kept, len(kept) < len(answered)
}

// gatePermits passes the rule destinations of one family. The block is on the tunnel
// alone, so the permit needs no interface.
func gatePermits(permitted []netip.Prefix, family dnsFamily) []blockFilter {
	networks := ofFamily(validPrefixes(permitted...), family)
	if len(networks) == 0 {
		return nil
	}
	return []blockFilter{{
		Name:     fmt.Sprintf("Verqis: permit %d rule destinations on the tunnel (%s)", len(networks), family),
		Family:   family,
		Permit:   true,
		Weight:   weightPermitNetwork,
		Match:    matchNetwork,
		Networks: networks,
	}}
}
