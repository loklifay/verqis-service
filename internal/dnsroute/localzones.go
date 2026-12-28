package dnsroute

import (
	"net/netip"

	"verqis.local/netkit/localnet"
)

// answerersOf keeps the [resolvers] that may be asked about the names of [zones].
func answerersOf(zones *localnet.Zones, resolvers []upstreamAddress) []upstreamAddress {
	kept := make([]upstreamAddress, 0, len(resolvers))
	for _, resolver := range resolvers {
		if endpoint, err := netip.ParseAddrPort(resolver.address); err == nil && zones.Answers(endpoint.Addr()) {
			kept = append(kept, resolver)
		}
	}
	return kept
}
