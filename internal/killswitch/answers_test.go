package killswitch

import (
	"fmt"
	"net/netip"
	"testing"
)

// What answers them belongs to the flow, nothing answered is opened inward.
func TestAnsweredDestinationsAreLetOutByFamilyInGroups(t *testing.T) {
	answered := prefixes(t, "2001:db8::7/128")
	for host := range groupedDestinations + 1 {
		answered = append(answered, netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.1/32", host/256, host%256)))
	}

	filters := answerPermits(answered)

	var sizes []int
	for _, filter := range filters {
		if !filter.Permit || filter.Inbound || filter.Match != matchNetwork {
			t.Errorf("%q: want an outbound permit of destinations", filter.Name)
		}
		sizes = append(sizes, len(filter.Networks))
	}
	if len(sizes) != 3 || sizes[0] != groupedDestinations || sizes[1] != 1 || sizes[2] != 1 ||
		filters[2].Family != familyV6 {
		t.Errorf("groups of %v, want %d and 1 of IPv4, then 1 of IPv6", sizes, groupedDestinations)
	}
}
