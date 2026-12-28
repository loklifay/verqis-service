// Package dnsroute turns names into routes by watching DNS answers: a rule
// about a zone becomes a few host routes instead of the zone's thousands of
// prefixes.
package dnsroute

import (
	"net/netip"
	"strings"

	"verqis-service/internal/flowcond"
	"verqis.local/netkit/nameindex"
	"verqis.local/netkit/rulelist"
)

// Direction is where matching traffic goes, as the client names it. An unknown word reads as the tunnel.
type Direction string

const (
	DirectionTunnel Direction = "tunnel"
	DirectionBypass Direction = "bypass"
	DirectionBlock  Direction = "block"
)

// Kind is what a rule matches on. Only the name kinds reach this package.
type Kind string

const (
	KindDomain Kind = "domain"
	KindZone   Kind = "zone"

	// KindIP is an address or subnet, matched elsewhere. A refusal of one travels with the name rules.
	KindIP Kind = "ip"

	// KindGeoIP is a country of geoip.dat, which the caller turns into routes.
	KindGeoIP Kind = "geoip"

	// KindRegex is a pattern over the whole name, in the RE2 subset the client checks. Walked only when the maps missed.
	KindRegex Kind = "regex"

	// KindList is the names and zones of a [rulelist] file, valued by the SHA-256 of its bytes.
	KindList Kind = "list"

	// KindGeosite is a category of geosite.dat, whose names are asked after every other rule about a name.
	KindGeosite Kind = "geosite"
)

type Rule struct {
	Kind      Kind      `json:"kind"`
	Value     string    `json:"value"`
	Direction Direction `json:"direction"`
	Enabled   *bool     `json:"enabled,omitempty"`

	// The digest of the provider's table a [KindGeoIP] or [KindGeosite] rule reads, empty for the device's own.
	Table string `json:"table,omitempty"`

	// When holds the rule to part of its value's flows. Only a refusal is held,
	// as a route carries no port.
	When flowcond.Condition `json:"-"`

	// Set is what a [KindList] rule holds, read by the caller from the file its value names.
	Set *rulelist.Set `json:"-"`

	// Category is what a [KindGeosite] rule holds, read by the caller from the table it names.
	Category nameindex.Category `json:"-"`
}

func (r Rule) active() bool { return r.Enabled == nil || *r.Enabled }

// Rules is the name half of the client policy in written order. The maps key
// the same rules for lookup by label.
type Rules struct {
	// Where everything no rule matches goes.
	Default Direction

	List []Rule

	names nameindex.Index[Rule]
	held  heldNames
}

// NameRules keeps only what this package can act on. A held rule that does not
// refuse is dropped, as widening it to every flow would act where it was not asked to.
func NameRules(list []Rule, byDefault Direction) Rules {
	rules := Rules{
		Default: routableDefault(byDefault),
		List:    make([]Rule, 0, len(list)),
	}
	for _, rule := range list {
		if !rule.active() || rule.Value == "" {
			continue
		}
		direction := known(rule.Direction)
		held := !rule.When.Plain()
		if held && direction != DirectionBlock {
			continue
		}
		switch rule.Kind {
		case KindDomain, KindZone:
			value := canonical(rule.Value)
			kept := Rule{
				Kind:      rule.Kind,
				Value:     value,
				Direction: direction,
				When:      rule.When,
			}
			rules.List = append(rules.List, kept)
			switch {
			case held:
				rules.held.add(rule.Kind, value, rule.When)
			case rule.Kind == KindDomain:
				rules.names.AddName(value, kept)
			default:
				rules.names.AddZone(value, kept)
			}

		case KindRegex:
			kept := Rule{
				Kind:      rule.Kind,
				Value:     rule.Value,
				Direction: direction,
				When:      rule.When,
			}
			if held && rules.held.addPattern(rule.Value, rule.When) ||
				!held && rules.names.AddPattern(rule.Value, rules.held.rank(rule.Value), kept) {
				rules.List = append(rules.List, kept)
			}

		case KindList:
			// The caller fails the session on a list it could not read.
			if held || rule.Set == nil {
				continue
			}
			kept := Rule{
				Kind:      rule.Kind,
				Value:     rule.Value,
				Direction: direction,
				Set:       rule.Set,
			}
			rules.List = append(rules.List, kept)
			rules.names.AddSet(kept.Set, kept)

		case KindGeosite:
			// As with a list, the caller fails the session on a table it could not read.
			if rule.Category == nil {
				continue
			}
			kept := Rule{
				Kind:      rule.Kind,
				Value:     canonical(rule.Value),
				Direction: direction,
				Table:     rule.Table,
				When:      rule.When,
				Category:  rule.Category,
			}
			rules.List = append(rules.List, kept)
			code := "geosite:" + kept.Table + ":" + kept.Value
			if held {
				rules.held.addCategory(code, kept.Category, kept.When)
			} else {
				rules.names.AddCategory(code, kept.Category, rules.held.rank(code), kept)
			}
		}
	}
	return rules
}

// known maps a direction this package does not know to the tunnel, the fail-closed
// answer.
func known(direction Direction) Direction {
	switch direction {
	case DirectionBypass, DirectionBlock:
		return direction
	default:
		return DirectionTunnel
	}
}

// routableDefault reads a refusing default as the tunnel: refusing everything would
// carry nothing.
func routableDefault(direction Direction) Direction {
	if direction == DirectionBypass {
		return DirectionBypass
	}
	return DirectionTunnel
}

func (r Rules) Empty() bool { return len(r.List) == 0 }

// AnyBypass decides who owns the routes: a full-route tunnel makes
// amneziawg-windows install a kill switch that drops bypass packets.
func (r Rules) AnyBypass() bool {
	for _, rule := range r.List {
		if rule.Direction == DirectionBypass {
			return true
		}
	}
	return false
}

func (r Rules) AnyTunnel() bool {
	for _, rule := range r.List {
		if rule.Direction == DirectionTunnel {
			return true
		}
	}
	return false
}

// AnyRefusal decides whether the session opens a refusal set at all.
func (r Rules) AnyRefusal() bool {
	for _, rule := range r.List {
		if rule.Direction == DirectionBlock {
			return true
		}
	}
	return false
}

// Match answers where a name goes and whether a rule said so. The most specific rule wins,
// a name over its zone. Patterns are tried after that, the first written winning.
func (r Rules) Match(name string) (Direction, bool) {
	if rule, found := r.MatchRule(name); found {
		return rule.Direction, true
	}
	return r.Default, false
}

// MatchRule is [Rules.Match] that also says which rule answered. It asks without
// a flow, so a held rule never answers.
func (r Rules) MatchRule(name string) (Rule, bool) {
	return r.names.Match(name)
}

func matchesName(kind Kind, value, name string) bool {
	if value == name {
		return true
	}
	// A zone covers everything under it, a name covers only itself.
	return kind == KindZone && strings.HasSuffix(name, "."+value)
}

// ResolverRule says which resolver a name is asked at, apart from where its traffic
// goes.
type ResolverRule struct {
	Kind     Kind
	Value    string
	Resolver netip.Addr

	// Network asks at the resolvers of the network under the tunnel, whichever they are, in place of [ResolverRule.Resolver].
	Network bool
}

// ResolverRules is that list, in the order it was written, with its resolvers keyed for
// lookup by label.
type ResolverRules struct {
	List []ResolverRule

	resolvers nameindex.Index[netip.Addr]
}

// NameResolvers keeps the name kinds with a value and somewhere to ask.
func NameResolvers(list []ResolverRule) ResolverRules {
	rules := ResolverRules{List: make([]ResolverRule, 0, len(list))}
	for _, rule := range list {
		if rule.Kind != KindDomain && rule.Kind != KindZone {
			continue
		}
		if rule.Value == "" || !rule.Network && !rule.Resolver.IsValid() {
			continue
		}
		resolver := rule.Resolver.Unmap()
		if rule.Network {
			resolver = netip.Addr{}
		}
		rules.List = append(rules.List, ResolverRule{
			Kind:     rule.Kind,
			Value:    canonical(rule.Value),
			Resolver: resolver,
			Network:  rule.Network,
		})
		if rule.Kind == KindDomain {
			rules.resolvers.AddName(rule.Value, resolver)
		} else {
			rules.resolvers.AddZone(rule.Value, resolver)
		}
	}
	return rules
}

func (r ResolverRules) Empty() bool { return len(r.List) == 0 }

// Match answers where a name is asked, the zero address for the network's own resolvers. The
// longest matching value wins, a name over the zone of it.
func (r ResolverRules) Match(name string) (netip.Addr, bool) {
	return r.resolvers.Match(name)
}

// AsksNetwork answers whether some name is asked past the tunnel, at the network's own resolvers.
func (r ResolverRules) AsksNetwork() bool {
	for _, rule := range r.List {
		if rule.Network {
			return true
		}
	}
	return false
}

// Addresses lists every named resolver, which host routes must avoid.
func (r ResolverRules) Addresses() []netip.Addr {
	addresses := make([]netip.Addr, 0, len(r.List))
	for _, rule := range r.List {
		if rule.Resolver.IsValid() {
			addresses = append(addresses, rule.Resolver)
		}
	}
	return addresses
}

func canonical(name string) string { return nameindex.Canonical(name) }
