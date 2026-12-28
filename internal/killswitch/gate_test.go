package killswitch

import (
	"net/netip"
	"testing"
)

// What answers opened stays open while a route still carries it and closes once
// none does. The gate's own rule destinations are not answers and are not asked.
func TestTheGateRetainsOnlyTheAnswersRoutesStillCarry(t *testing.T) {
	kept, closed := netip.MustParsePrefix("198.51.100.7/32"), netip.MustParsePrefix("198.51.100.8/32")
	answered := map[netip.Prefix]struct{}{kept: {}, closed: {}}

	retain, dropped := retained(answered, []netip.Prefix{kept, netip.MustParsePrefix("203.0.113.0/24")})
	if _, open := retain[closed]; open || !dropped {
		t.Errorf("an address no route carries stayed open: %v", retain)
	}
	if _, open := retain[kept]; !open || len(retain) != 1 {
		t.Errorf("kept %v, want %v alone", retain, kept)
	}

	if _, dropped = retained(retain, []netip.Prefix{kept}); dropped {
		t.Error("nothing to close was reported closed")
	}
}

func TestTheGateBlocksOnlyOutboundOnTheTunnel(t *testing.T) {
	plan := planGate(11, nil)

	for _, filter := range plan {
		if filter.Inbound {
			t.Errorf("%q acts inbound, where a forwarded port would close", filter.Name)
		}
		if !filter.Permit && (filter.Match != matchTunnel || filter.Tunnel != 11) {
			t.Errorf("%q blocks something other than the tunnel", filter.Name)
		}
	}
	if got := count(plan, matchTunnel); got != 2 {
		t.Errorf("the tunnel is closed on %d layers, want both families", got)
	}
	if got := count(plan, matchOwnService); got != 2 {
		t.Errorf("the service passes on %d layers, want both families", got)
	}
}

func TestTheGateLetsRuleDestinationsThroughByFamily(t *testing.T) {
	plan := planGate(11, prefixes(t, "203.0.113.0/24", "198.51.100.7/32", "2001:db8::/32"))

	byFamily := map[dnsFamily]int{}
	for _, filter := range plan {
		if filter.Match == matchNetwork {
			byFamily[filter.Family] += len(filter.Networks)
		}
	}
	if byFamily[familyV4] != 2 || byFamily[familyV6] != 1 {
		t.Errorf("rule destinations per family %v, want two IPv4 and one IPv6", byFamily)
	}
}

func TestEveryGatePermitOutweighsItsBlock(t *testing.T) {
	plan := planGate(11, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})

	for _, filter := range plan {
		if filter.Permit && filter.Weight <= weightBlockEverything {
			t.Errorf("%q permits at weight %d, the block sits at %d",
				filter.Name, filter.Weight, weightBlockEverything)
		}
	}
}

func TestTheGateLeavesTheMachineTalkingToItself(t *testing.T) {
	plan := planGate(11, nil)

	if got := count(plan, matchLocalTraffic); got != 2 {
		t.Errorf("traffic that stays on the machine passes on %d layers, want both families: "+
			"the service's resolver listens on the tunnel's own address", got)
	}
}

// A network change that leaves the adapter and the rule destinations as they were
// lays nothing again. Their order is the rules', not the gate's.
func TestOnlyTheSameAdapterAndDestinationsLeaveTheGateStanding(t *testing.T) {
	first, second := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")
	started := []netip.Prefix{first, second}
	for _, entry := range []struct {
		name    string
		running bool
		luid    uint64
		asked   []netip.Prefix
		want    bool
	}{
		{"the same", true, 11, []netip.Prefix{first, second}, true},
		{"the same in another order", true, 11, []netip.Prefix{second, first}, true},
		{"a gate not running", false, 11, started, false},
		{"another adapter", true, 12, started, false},
		{"one destination fewer", true, 11, []netip.Prefix{first}, false},
		{"another destination", true, 11, []netip.Prefix{first, netip.MustParsePrefix("203.0.113.0/24")}, false},
	} {
		if got := gateStands(entry.running, 11, started, entry.luid, entry.asked); got != entry.want {
			t.Errorf("%s: stands = %v, want %v", entry.name, got, entry.want)
		}
	}
}
