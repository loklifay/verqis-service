package killswitch

import (
	"net/netip"
	"slices"
	"testing"

	"verqis-service/internal/flowcond"
)

func TestARefusalPlanPermitsNothing(t *testing.T) {
	plan := planRefusals(prefixes(t, "198.51.100.0/24", "2001:db8::/32"))

	for _, filter := range plan {
		if filter.Permit {
			t.Errorf("%q permits inside the refusal set", filter.Name)
		}
		if filter.Weight != weightRefuse {
			t.Errorf("%q sits at weight %d rather than %d",
				filter.Name, filter.Weight, weightRefuse)
		}
	}
}

func TestAllThePrefixesOfAFamilyShareOneRefusal(t *testing.T) {
	many := make([]netip.Prefix, 0, 400)
	for i := range 200 {
		many = append(many,
			netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, byte(i), 0}), 24),
			netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i)}), 40),
		)
	}

	plan := planRefusals(many)
	if len(plan) != 4 {
		t.Fatalf("%d filters for 400 prefixes, want 4", len(plan))
	}
	for _, filter := range plan {
		if len(filter.Networks) != 200 {
			t.Errorf("%q carries %d prefixes, want 200", filter.Name, len(filter.Networks))
		}
		for _, network := range filter.Networks {
			if (familyOf(network.Addr()) == familyV4) != (filter.Family == familyV4) {
				t.Errorf("%q carries %v of the other family", filter.Name, network)
			}
		}
	}
}

func TestARefusalActsBothWays(t *testing.T) {
	plan := planRefusals(prefixes(t, "198.51.100.0/24"))

	if len(plan) != 2 {
		t.Fatalf("%d filters for one IPv4 prefix, want 2", len(plan))
	}
	ways := map[bool]bool{}
	for _, filter := range plan {
		ways[filter.Inbound] = true
		if filter.Family != familyV4 {
			t.Errorf("%q reached IPv6 with nothing of that family", filter.Name)
		}
	}
	if !ways[false] || !ways[true] {
		t.Error("a refusal acted in one direction only")
	}
}

func TestARefusalPlanOfNothingIsEmpty(t *testing.T) {
	if plan := planRefusals(nil); len(plan) != 0 {
		t.Fatalf("%d filters for no prefixes", len(plan))
	}
	if plan := planRefusals([]netip.Prefix{{}}); len(plan) != 0 {
		t.Fatalf("%d filters for a prefix that is not one", len(plan))
	}
}

func TestANewSetCarriesWhatAnswersRefusedOnce(t *testing.T) {
	answered := map[netip.Prefix]struct{}{
		netip.MustParsePrefix("192.0.2.9/32"):    {},
		netip.MustParsePrefix("198.51.100.0/24"): {},
	}

	got := withAnswers(prefixes(t, "198.51.100.0/24", "203.0.113.0/24"), answered, netip.Prefix.Compare)

	want := prefixes(t, "198.51.100.0/24", "203.0.113.0/24", "192.0.2.9/32")
	if !slices.Equal(got, want) {
		t.Errorf("the new set refuses %v, want %v", got, want)
	}
}

// The refusal set has no executable to name, and the condition that needs one would
// read a nil pointer.
func TestARefusalPlanNamesNoExecutable(t *testing.T) {
	plan := planRefusals(prefixes(t, "198.51.100.0/24", "2001:db8::/32"))

	if len(plan) == 0 {
		t.Fatal("the plan is empty, so it proves nothing")
	}
	for _, filter := range plan {
		if filter.Match == matchOwnService {
			t.Errorf("%q asks for the executable the refusal set cannot name", filter.Name)
		}
	}
}

func TestAHeldRefusalActsOutboundOnItsFlowsAlone(t *testing.T) {
	quic := flowcond.Condition{Protocol: flowcond.UDP, Ports: "443"}
	plan := planRefusalsOf([]flowcond.Refusal{
		{Prefix: netip.MustParsePrefix("198.51.100.0/24")},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), When: quic},
	})

	var held []blockFilter
	for _, filter := range plan {
		if filter.Match == matchHeldNetwork {
			held = append(held, filter)
		} else if slices.Contains(filter.Networks, netip.MustParsePrefix("203.0.113.0/24")) {
			t.Errorf("%q refuses the held network for every flow", filter.Name)
		}
	}
	if len(held) != 1 {
		t.Fatalf("%d held filters, want one outbound IPv4 filter", len(held))
	}
	filter := held[0]
	if filter.Inbound || filter.Permit || filter.Weight != weightRefuse || filter.When != quic ||
		!slices.Equal(filter.Networks, prefixes(t, "203.0.113.0/24")) {
		t.Errorf("the held refusal is %+v", filter)
	}
	if len(plan) != 3 {
		t.Errorf("%d filters, want the plain refusal both ways and the held one", len(plan))
	}
}

func TestTheNetworksOfOneConditionShareAFilterPerFamily(t *testing.T) {
	quic := flowcond.Condition{Protocol: flowcond.UDP, Ports: "443"}
	web := flowcond.Condition{Protocol: flowcond.TCP, Ports: "80"}
	plan := planHeldRefusals([]flowcond.Refusal{
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), When: quic},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), When: quic},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), When: quic},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), When: web},
	})

	if len(plan) != 3 {
		t.Fatalf("%d filters, want IPv4 and IPv6 for one condition and IPv4 for the other", len(plan))
	}
	if plan[0].When != quic || plan[0].Family != familyV4 ||
		!slices.Equal(plan[0].Networks, prefixes(t, "198.51.100.0/24", "203.0.113.0/24")) {
		t.Errorf("the first filter is %+v", plan[0])
	}
	if plan[1].When != quic || plan[1].Family != familyV6 {
		t.Errorf("the second filter is %+v", plan[1])
	}
	if plan[2].When != web || !slices.Equal(plan[2].Networks, prefixes(t, "203.0.113.0/24")) {
		t.Errorf("the third filter is %+v", plan[2])
	}
}

func TestANewSetCarriesWhatAnswersRefusedForSomeFlows(t *testing.T) {
	quic := flowcond.Condition{Protocol: flowcond.UDP, Ports: "443"}
	answered := map[flowcond.Refusal]struct{}{
		{Prefix: netip.MustParsePrefix("192.0.2.9/32"), When: quic}: {},
		{Prefix: netip.MustParsePrefix("192.0.2.9/32")}:             {},
	}

	got := withAnswers(Refusals{Networks: prefixes(t, "192.0.2.9/32")}.entries(), answered, flowcond.Refusal.Compare)

	want := []flowcond.Refusal{
		{Prefix: netip.MustParsePrefix("192.0.2.9/32")},
		{Prefix: netip.MustParsePrefix("192.0.2.9/32"), When: quic},
	}
	if !slices.Equal(got, want) {
		t.Errorf("the new set refuses %v, want %v", got, want)
	}
}
