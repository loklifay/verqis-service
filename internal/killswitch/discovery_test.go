package killswitch

import (
	"net/netip"
	"slices"
	"testing"
)

func TestDiscoveryIsRefusedOnlyOutboundOnTheTunnel(t *testing.T) {
	plan := planDiscovery(11)

	if len(plan) != 2 {
		t.Fatalf("%d filters, want one per family", len(plan))
	}
	for _, filter := range plan {
		if filter.Inbound || filter.Permit {
			t.Errorf("%q is not an outbound block", filter.Name)
		}
		if filter.Match != matchDiscovery || filter.Tunnel != 11 {
			t.Errorf("%q acts beyond the tunnel", filter.Name)
		}
		for _, group := range filter.Networks {
			if familyOf(group.Addr()) != filter.Family {
				t.Errorf("%q names %v of the other family", filter.Name, group)
			}
		}
	}
}

// A group a router would forward is no discovery, and the tunnel may carry it.
func TestDiscoveryNamesTheLinkGroupsAndSSDP(t *testing.T) {
	var groups []netip.Prefix
	for _, filter := range planDiscovery(11) {
		groups = append(groups, filter.Networks...)
	}
	covered := func(address string) bool {
		return slices.ContainsFunc(groups, func(group netip.Prefix) bool {
			return group.Contains(netip.MustParseAddr(address))
		})
	}

	for _, asked := range []string{"224.0.0.251", "224.0.0.252", "239.255.255.250", "ff02::fb", "ff02::1:3", "ff02::c", "ff05::c"} {
		if !covered(asked) {
			t.Errorf("%s stays open on the tunnel", asked)
		}
	}
	for _, carried := range []string{"239.1.2.3", "232.0.0.1", "ff0e::1", "8.8.8.8"} {
		if covered(carried) {
			t.Errorf("%s is refused, though no discovery uses it", carried)
		}
	}
}
