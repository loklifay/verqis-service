package killswitch

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// groupedDestinations is how many destinations merge into one group filter.
// Every filter costs each new connection a check: 60 000 made it 14 times slower.
const groupedDestinations = 256

// answerBook is what name answers route past the tunnel: a rule names the site,
// and only its answer says the address the block must let out.
type answerBook map[netip.Prefix]struct{}

func (b answerBook) sorted() []netip.Prefix {
	return slices.SortedFunc(maps.Keys(b), netip.Prefix.Compare)
}

// forget drops [destinations] and answers whether any was held.
func (b answerBook) forget(destinations []netip.Prefix) bool {
	dropped := false
	for _, destination := range destinations {
		if _, held := b[destination]; held {
			delete(b, destination)
			dropped = true
		}
	}
	return dropped
}

// answerPermits let the answered destinations out, a group of them per filter
// as [groupedDestinations] says. Outbound alone: what answers them belongs to
// the flow, and nothing there is meant to reach this machine.
func answerPermits(answered []netip.Prefix) []blockFilter {
	var filters []blockFilter
	for _, family := range []dnsFamily{familyV4, familyV6} {
		for group := range slices.Chunk(ofFamily(validPrefixes(answered...), family), groupedDestinations) {
			filters = append(filters, blockFilter{
				Name:     fmt.Sprintf("Verqis: permit %d answered destinations past the tunnel (%s)", len(group), family),
				Family:   family,
				Permit:   true,
				Weight:   weightPermitNetwork,
				Match:    matchNetwork,
				Networks: slices.Clone(group),
			})
		}
	}
	return filters
}
