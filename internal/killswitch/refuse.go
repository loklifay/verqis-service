package killswitch

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"verqis-service/internal/flowcond"
)

// errNoRefusalSet is a refusal arriving before the set was opened: an ordering
// problem, not a filter the engine refused.
var errNoRefusalSet = errors.New("refusals: the set is not open")

// refusalLabel names one refusal set in the filtering engine and in the log.
type refusalLabel struct {
	set, description, sublayer, sublayerDescription string
	chain, log, networks                            string
}

var (
	ruleRefusals = refusalLabel{
		set:                 "Verqis refusals",
		description:         "Refuses the addresses a traffic rule named",
		sublayer:            "Verqis-Refusal-Sublayer",
		sublayerDescription: "Refuses what a rule said goes nowhere",
		chain:               "refusals",
		log:                 "refusals",
		networks:            "networks a rule named",
	}
	strandedRefusals = refusalLabel{
		set:                 "Verqis stranded",
		description:         "Refuses what a rule sends past the tunnel where the network has no way out for it",
		sublayer:            "Verqis-Stranded-Sublayer",
		sublayerDescription: "Keeps what is to go past the tunnel out of it",
		chain:               "stranded",
		log:                 "stranded",
		networks:            "networks with no way out past the tunnel",
	}
)

// Refusals is what a refusal set holds: networks refused whole, and networks
// refused only for the flows a rule holds to.
type Refusals struct {
	Networks []netip.Prefix
	Held     []flowcond.Refusal
}

// entries are the networks as plain refusals, then the held ones.
func (r Refusals) entries() []flowcond.Refusal {
	entries := make([]flowcond.Refusal, 0, len(r.Networks)+len(r.Held))
	for _, network := range r.Networks {
		entries = append(entries, flowcond.Refusal{Prefix: network})
	}
	return append(entries, r.Held...)
}

// withAnswers is [listed] and then what name answers added, each once, in the order [compare] gives.
func withAnswers[K comparable](listed []K, answered map[K]struct{}, compare func(K, K) int) []K {
	carried := make([]K, 0, len(answered))
	for destination := range answered {
		if !slices.Contains(listed, destination) {
			carried = append(carried, destination)
		}
	}
	slices.SortFunc(carried, compare)
	return slices.Concat(listed, carried)
}

// weightRefuse: the sublayer holds refusals alone, and a block in one sublayer
// beats a permit in any other.
const weightRefuse = 8

// planRefusals refuses the named addresses in at most four filters, both
// directions of each family, since conditions on one field are ORed.
func planRefusals(networks []netip.Prefix) []blockFilter {
	filters := make([]blockFilter, 0, 4)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		ofThisFamily := ofFamily(validPrefixes(networks...), family)
		if len(ofThisFamily) == 0 {
			continue
		}
		for _, inbound := range []bool{false, true} {
			filters = append(filters, blockFilter{
				Name:     refusedNetworksName(ofThisFamily, inbound),
				Family:   family,
				Inbound:  inbound,
				Weight:   weightRefuse,
				Match:    matchNetwork,
				Networks: ofThisFamily,
			})
		}
	}
	return filters
}

// planRefusalsOf refuses the plain entries both ways and the held ones as
// [planHeldRefusals] does.
func planRefusalsOf(entries []flowcond.Refusal) []blockFilter {
	var plain []netip.Prefix
	var held []flowcond.Refusal
	for _, entry := range entries {
		if entry.When.Plain() {
			plain = append(plain, entry.Prefix)
		} else {
			held = append(held, entry)
		}
	}
	return append(planRefusals(plain), planHeldRefusals(held)...)
}

// planHeldRefusals refuses each condition's networks in one filter per family,
// outbound alone: a remote port is the one a flow of this machine was sent to.
func planHeldRefusals(held []flowcond.Refusal) []blockFilter {
	var conditions []flowcond.Condition
	networks := map[flowcond.Condition][]netip.Prefix{}
	for _, refusal := range held {
		if !refusal.Prefix.IsValid() || refusal.When.Plain() {
			continue
		}
		if _, seen := networks[refusal.When]; !seen {
			conditions = append(conditions, refusal.When)
		}
		networks[refusal.When] = append(networks[refusal.When], refusal.Prefix)
	}
	var filters []blockFilter
	for _, when := range conditions {
		for _, family := range []dnsFamily{familyV4, familyV6} {
			ofThisFamily := ofFamily(networks[when], family)
			if len(ofThisFamily) == 0 {
				continue
			}
			filters = append(filters, blockFilter{
				Name:     fmt.Sprintf("Verqis: refuse %s to %d networks a rule named (%s)", when, len(ofThisFamily), family),
				Family:   family,
				Weight:   weightRefuse,
				Match:    matchHeldNetwork,
				Networks: ofThisFamily,
				When:     when,
			})
		}
	}
	return filters
}

func heldCount(entries []flowcond.Refusal) int {
	held := 0
	for _, entry := range entries {
		if !entry.When.Plain() {
			held++
		}
	}
	return held
}

func refusedNetworksName(networks []netip.Prefix, inbound bool) string {
	if len(networks) == 1 {
		return fmt.Sprintf("Verqis: refuse %s (%s)", networks[0], wayOf(inbound))
	}
	return fmt.Sprintf("Verqis: refuse %d networks a rule named (%s)",
		len(networks), wayOf(inbound))
}
