// Package proxy is the local SOCKS5 and HTTP port, the proxy mode of the WireGuard
// family. The XRay core listens on such a port itself.
package proxy

import (
	"net/netip"
	"slices"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/flowcond"
)

// Policy applies the session's routing rules per flow, as they would act around the
// tunnel.
type Policy struct {
	Names dnsroute.Rules

	// Tunnel and Bypass are address rules, countries arrive here as prefixes.
	Tunnel []netip.Prefix
	Bypass []netip.Prefix

	// Refused is checked before the other two: a refusal is not a direction.
	Refused []netip.Prefix

	// Held are addresses refused for some flows alone, checked by [Policy.RefusesFlow].
	Held []flowcond.Refusal

	index *policyIndex

	// revision tells the policies of one server apart, zero before it has set any.
	revision uint64
}

type policyIndex struct {
	tunnel, bypass, refused *prefixSet
	held                    []heldLookup
}

// heldLookup is the held refusals of one condition.
type heldLookup struct {
	when     flowcond.Condition
	prefixes prefixLookup
}

// Indexed indexes the lists, which a country fills with tens of thousands of
// prefixes.
func (p Policy) Indexed() Policy {
	p.index = &policyIndex{
		tunnel:  newPrefixSet(p.Tunnel),
		bypass:  newPrefixSet(p.Bypass),
		refused: newPrefixSet(p.Refused),
		held:    heldLookupsOf(p.Held, true),
	}
	return p
}

// heldLookupsOf groups [held] by condition, each group a [prefixSet] when [indexed].
func heldLookupsOf(held []flowcond.Refusal, indexed bool) []heldLookup {
	var conditions []flowcond.Condition
	grouped := map[flowcond.Condition][]netip.Prefix{}
	for _, refusal := range held {
		if _, seen := grouped[refusal.When]; !seen {
			conditions = append(conditions, refusal.When)
		}
		grouped[refusal.When] = append(grouped[refusal.When], refusal.Prefix)
	}
	lookups := make([]heldLookup, 0, len(conditions))
	for _, when := range conditions {
		var prefixes prefixLookup = prefixList(grouped[when])
		if indexed {
			prefixes = newPrefixSet(grouped[when])
		}
		lookups = append(lookups, heldLookup{when: when, prefixes: prefixes})
	}
	return lookups
}

// ForName answers whether a rule about the name decides the flow, which socks5h
// lets happen before anything resolves it.
func (p Policy) ForName(name string) (dnsroute.Direction, bool) {
	return p.Names.Match(name)
}

// addressRules says whether any rule acts on an address rather than a name.
func (p Policy) addressRules() bool {
	return len(p.Tunnel) > 0 || len(p.Bypass) > 0 || len(p.Refused) > 0 || len(p.Held) > 0
}

// RefusesFlow answers whether a held refusal takes a flow of [protocol] to
// [port]: a held rule about [name], or one about [address] unless a plain rule
// about the name decided the flow, as names come before addresses here.
func (p Policy) RefusesFlow(name string, address netip.Addr, protocol uint8, port uint16) bool {
	if name != "" {
		for _, when := range p.Names.HeldFor(name) {
			if when.Holds(protocol, port) {
				return true
			}
		}
	}
	if !address.IsValid() || len(p.Held) == 0 {
		return false
	}
	if name != "" {
		if _, matched := p.Names.Match(name); matched {
			return false
		}
	}
	return p.holdsAddress(address, protocol, port)
}

// holdsAddress answers whether a held rule about [address] takes the flow.
func (p Policy) holdsAddress(address netip.Addr, protocol uint8, port uint16) bool {
	var held []heldLookup
	if p.index != nil {
		held = p.index.held
	} else {
		held = heldLookupsOf(p.Held, false)
	}
	target := address.Unmap()
	for _, lookup := range held {
		if !lookup.when.Holds(protocol, port) {
			continue
		}
		if _, found := lookup.prefixes.longest(target); found {
			return true
		}
	}
	return false
}

func (p Policy) ForAddress(address netip.Addr) dnsroute.Direction {
	direction, _ := p.Decide(address)
	return direction
}

// Decide is [Policy.ForAddress] that also reports whether a prefix matched. The
// longest prefix wins between the lists, a refusal wins outright.
func (p Policy) Decide(address netip.Addr) (dnsroute.Direction, bool) {
	target := address.Unmap()
	tunnels, bypasses, refusals := p.lookups()
	if _, found := refusals.longest(target); found {
		return dnsroute.DirectionBlock, true
	}
	tunnel, inTunnel := tunnels.longest(target)
	bypass, inBypass := bypasses.longest(target)
	switch {
	case inBypass && (!inTunnel || bypass.Bits() > tunnel.Bits()):
		return dnsroute.DirectionBypass, true
	case inTunnel:
		return dnsroute.DirectionTunnel, true
	default:
		return p.Names.Default, false
	}
}

type prefixLookup interface {
	longest(address netip.Addr) (netip.Prefix, bool)
}

func (p Policy) lookups() (tunnel, bypass, refused prefixLookup) {
	if p.index != nil {
		return p.index.tunnel, p.index.bypass, p.index.refused
	}
	return prefixList(p.Tunnel), prefixList(p.Bypass), prefixList(p.Refused)
}

type prefixList []netip.Prefix

// longest is the narrowest of the prefixes that holds the address.
func (prefixes prefixList) longest(address netip.Addr) (netip.Prefix, bool) {
	var best netip.Prefix
	found := false
	for _, prefix := range prefixes {
		if prefix.Addr().BitLen() != address.BitLen() || !prefix.Contains(address) {
			continue
		}
		if !found || prefix.Bits() > best.Bits() {
			best, found = prefix, true
		}
	}
	return best, found
}

// prefixSet finds the longest prefix holding an address with one lookup per
// length present.
type prefixSet struct {
	prefixes map[netip.Prefix]struct{}
	lengths  []int
}

func newPrefixSet(prefixes []netip.Prefix) *prefixSet {
	set := &prefixSet{prefixes: make(map[netip.Prefix]struct{}, len(prefixes))}
	seen := map[int]bool{}
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked()
		set.prefixes[prefix] = struct{}{}
		if !seen[prefix.Bits()] {
			seen[prefix.Bits()] = true
			set.lengths = append(set.lengths, prefix.Bits())
		}
	}
	slices.Sort(set.lengths)
	slices.Reverse(set.lengths)
	return set
}

func (s *prefixSet) longest(address netip.Addr) (netip.Prefix, bool) {
	for _, bits := range s.lengths {
		if bits > address.BitLen() {
			continue
		}
		candidate := netip.PrefixFrom(address, bits).Masked()
		if _, found := s.prefixes[candidate]; found {
			return candidate, true
		}
	}
	return netip.Prefix{}, false
}
