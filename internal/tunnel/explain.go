package tunnel

import (
	"errors"
	"net/netip"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/geoip"
	"verqis-service/internal/geostore"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/logging"
	"verqis-service/internal/proxy"
)

// ErrNoRouteAnswer: no session, or an engine with no way to say.
var ErrNoRouteAnswer = errors.New("no engine can explain a route now")

// Why a WireGuard-family flow goes where it goes. Only route and family come
// from a routing table, the rest are the Android classifier's words too.
const (
	reasonRule     = "rule"
	reasonDefault  = "default"
	reasonResolver = "resolver"

	// A split list prefix, read back by the client as its rule, LAN or name snapshot.
	reasonRoute = "route"

	// An address of a family the tunnel does not carry at all.
	reasonFamily = "family"

	// The tunnel's own network, which the LAN bypass leaves in the tunnel.
	reasonTunnelSubnet = "tunnelSubnet"
)

// RouteAnswer is an engine's answer about a route, in the shape the client
// reads from all three engines.
type RouteAnswer struct {
	Engine       string          `json:"engine"`
	Explanations any             `json:"explanations"`
	Resolver     *ResolverAnswer `json:"resolver,omitempty"`

	// ChosenInTunnel says an including list is in force: the explanations are
	// for every other program.
	ChosenInTunnel bool `json:"chosenInTunnel,omitempty"`

	// App answers for the program the question named, and only then.
	App *AppAnswer `json:"app,omitempty"`
}

// ResolverAnswer is who is asked for the address of the name.
type ResolverAnswer struct {
	Route   string `json:"route"`
	Address string `json:"address,omitempty"`
}

// RouteVerdict is what the WireGuard family does with a flow to one address.
type RouteVerdict struct {
	Address   string     `json:"address,omitempty"`
	Direction string     `json:"direction"`
	Reason    string     `json:"reason"`
	Rule      *RouteRule `json:"rule,omitempty"`
	Prefix    string     `json:"prefix,omitempty"`

	// SharedAddress: the rule is another name's, whose answer laid the address.
	SharedAddress bool `json:"sharedAddress,omitempty"`
}

type RouteRule struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// routeTable is what a WireGuard-family session decides by.
type routeTable struct {
	routing NameRouting
	mode    int
	sites   []netip.Prefix

	// allowed is AllowedIPs, which the tunnel service routes by, none under allowedErr.
	allowed    []netip.Prefix
	allowedErr error

	// written are the address rules, which name an address before a country does.
	written []writtenRule

	// heldBy is what a name's answer laid for an address, nil without the session's resolver.
	heldBy func(netip.Addr) (dnsroute.Holding, bool)

	// followed are the local networks now let past the tunnel, as [followedLocalNetworks] has them.
	followed []netip.Prefix
}

func routeTableOf(document map[string]any, routing NameRouting) routeTable {
	table := routeTable{routing: routing}
	table.mode = splitMode(document)
	table.sites = prefixList(document["splitTunnelSites"])
	table.written = writtenRulesOf(document)
	if data, ok := jsondoc.ProtocolData(document, field(document, "protocol")); ok {
		table.allowed, table.allowedErr = peerPrefixesFor(document, data, routing)
	}
	return table
}

// countryLookup reads the table at most once per question, and only if needed.
type countryLookup func(address netip.Addr) (geoip.Country, bool)

// unattributed names no country: a country only says why, and its prefixes
// already settle where.
func unattributed(netip.Addr) (geoip.Country, bool) { return geoip.Country{}, false }

func countriesOf(wanted []geoip.Country) countryLookup {
	var table *geoip.Table
	read := false
	return func(address netip.Addr) (geoip.Country, bool) {
		if len(wanted) == 0 {
			return geoip.Country{}, false
		}
		if !read {
			read = true
			var err error
			release := geostore.Pin()
			table, err = geoip.Read(geoipTablePath, wanted)
			release()
			if err != nil {
				logging.Printf("explaining a route: the country table was not read: %v", err)
			}
		}
		if table == nil {
			return geoip.Country{}, false
		}
		return table.CountryOf(address)
	}
}

// explain answers in the order the machine settles an address: the server, then the
// filters, then a name's host route, then the longest laid prefix.
func (t routeTable) explain(name string, addresses []netip.Addr, countryOf countryLookup) []RouteVerdict {
	var named *dnsroute.Rule
	if name != "" && t.routing.RoutesNames() {
		if rule, found := t.routing.Rules.MatchRule(name); found {
			named = &rule
		}
	}
	if len(addresses) == 0 {
		if named != nil {
			return []RouteVerdict{ruled(named)}
		}
		return []RouteVerdict{{Direction: string(t.routing.Rules.Default), Reason: reasonDefault}}
	}

	verdicts := make([]RouteVerdict, 0, len(addresses))
	for _, address := range addresses {
		verdict := t.verdict(named, address.Unmap(), countryOf)
		verdict.Address = address.Unmap().String()
		verdicts = append(verdicts, verdict)
	}
	return verdicts
}

func (t routeTable) verdict(named *dnsroute.Rule, address netip.Addr, countryOf countryLookup) RouteVerdict {
	if named != nil && named.Direction == dnsroute.DirectionBlock {
		return ruled(named)
	}
	if refused, found := t.refusedByAddress(address); found {
		return refused
	}
	if _, found := longest(t.routing.RefusedPrefixes, address); found {
		return t.byCountry(address, dnsroute.DirectionBlock, countryOf)
	}

	settled := t.byRoutes(address, countryOf)
	// The rule is named whenever the route went its way.
	if named != nil &&
		(named.Direction != t.routing.Rules.Default || settled.Direction == string(named.Direction)) {
		settled = ruled(named)
	}
	return t.sharedWith(address, settled)
}

// sharedWith answers by the host route or refusal another name's answer laid
// for [address], where it sends the flow elsewhere than [settled] says.
func (t routeTable) sharedWith(address netip.Addr, settled RouteVerdict) RouteVerdict {
	if t.heldBy == nil {
		return settled
	}
	held, found := t.heldBy(address)
	if !found || string(held.Direction) == settled.Direction {
		return settled
	}
	rule, matched := t.routing.Rules.MatchRule(held.Name)
	if !matched {
		return settled
	}
	shared := ruled(&rule)
	shared.SharedAddress = true
	return shared
}

// byRoutes is the longest prefix among the laid routes, or AllowedIPs where the
// tunnel service laid them.
func (t routeTable) byRoutes(address netip.Addr, countryOf countryLookup) RouteVerdict {
	if !t.routing.OwnsRoutes() {
		if _, found := longest(t.allowed, address); found {
			return t.attribute(address, dnsroute.DirectionTunnel, countryOf)
		}
		return t.attribute(address, dnsroute.DirectionBypass, countryOf)
	}

	tunnel, intoTunnel := longest(t.routing.TunnelPrefixes, address)
	bypass, pastTunnel := longest(t.routing.BypassPrefixes, address)
	if subnet, found := longest(t.followed, address); found && (!pastTunnel || subnet.Bits() > bypass.Bits()) {
		bypass, pastTunnel = subnet, true
	}
	// Under an including list the tunnel's default is laid to lose to the physical one.
	if intoTunnel && tunnel.Bits() == 0 && t.routing.AppInclude {
		intoTunnel = false
	}
	switch {
	// A tie goes to the tunnel, except in include mode where its routes lose.
	case pastTunnel && (!intoTunnel || bypass.Bits() > tunnel.Bits() ||
		bypass.Bits() == tunnel.Bits() && t.routing.AppInclude):
		return t.attribute(address, dnsroute.DirectionBypass, countryOf)
	case intoTunnel:
		return t.attribute(address, dnsroute.DirectionTunnel, countryOf)
	default:
		return t.attribute(address, dnsroute.DirectionBypass, countryOf)
	}
}

// attribute names what sent [address] that way: a split list prefix, a resolver
// kept in the tunnel, an uncarried family, a country, or the default.
func (t routeTable) attribute(address netip.Addr, direction dnsroute.Direction, countryOf countryLookup) RouteVerdict {
	sitesGo := dnsroute.DirectionBypass
	if t.mode == splitInclude {
		sitesGo = dnsroute.DirectionTunnel
	}
	if t.mode != splitDisabled && direction == sitesGo {
		if site, found := longest(t.sites, address); found {
			return RouteVerdict{Direction: string(direction), Reason: reasonRoute, Prefix: site.String()}
		}
	}
	// Named by the network the client asked for, which it knows as local.
	if _, found := longest(t.followed, address); found && direction == dnsroute.DirectionBypass {
		if network, found := longest(t.routing.followedNetworks(), address); found {
			return RouteVerdict{Direction: string(direction), Reason: reasonRoute, Prefix: network.String()}
		}
	}
	if direction == dnsroute.DirectionTunnel {
		if _, found := longest(t.routing.privateResolvers(), address); found {
			return RouteVerdict{Direction: string(direction), Reason: reasonResolver}
		}
		if subnet, found := longest(t.routing.localTunnelSubnets(), address); found {
			return RouteVerdict{Direction: string(direction), Reason: reasonTunnelSubnet, Prefix: subnet.String()}
		}
	}
	if direction == dnsroute.DirectionBypass && address.Is6() && t.carriesNoV6() {
		return RouteVerdict{Direction: string(direction), Reason: reasonFamily}
	}
	if rule, found := t.writtenRuleOf(address); found && rule.direction == direction {
		return RouteVerdict{
			Direction: string(direction),
			Reason:    reasonRule,
			Rule:      &RouteRule{Kind: string(dnsroute.KindIP), Value: rule.value},
		}
	}
	for _, country := range t.routing.Countries {
		if countryDirectionOf(country.Direction) == direction {
			return t.byCountry(address, direction, countryOf)
		}
	}
	return RouteVerdict{Direction: string(direction), Reason: reasonDefault}
}

// explainPort answers for a port session by the listener's policy: a name rule
// settles a flow before any address, and the name is resolved on the side its
// flow leaves by.
func (t routeTable) explainPort(policy proxy.Policy, name string, addresses []netip.Addr, countryOf countryLookup) RouteAnswer {
	answer := RouteAnswer{Engine: "service"}
	resolvedBy := policy.Names.Default
	verdicts := make([]RouteVerdict, 0, max(len(addresses), 1))
	rule, named := dnsroute.Rule{}, false
	if name != "" {
		rule, named = policy.Names.MatchRule(name)
	}
	switch {
	case named:
		resolvedBy = rule.Direction
		if len(addresses) == 0 {
			verdicts = append(verdicts, ruled(&rule))
		}
		for _, address := range addresses {
			verdict := ruled(&rule)
			verdict.Address = address.Unmap().String()
			verdicts = append(verdicts, verdict)
		}
	case len(addresses) == 0:
		verdicts = append(verdicts, RouteVerdict{Direction: string(policy.Names.Default), Reason: reasonDefault})
	default:
		for _, address := range addresses {
			verdict := t.portVerdict(policy, address.Unmap(), countryOf)
			verdict.Address = address.Unmap().String()
			verdicts = append(verdicts, verdict)
		}
	}
	answer.Explanations = verdicts

	if name != "" {
		switch resolvedBy {
		case dnsroute.DirectionTunnel:
			answer.Resolver = &ResolverAnswer{Route: string(dnsroute.ResolverTunnel)}
		case dnsroute.DirectionBypass:
			answer.Resolver = &ResolverAnswer{Route: string(dnsroute.ResolverNetwork)}
		}
	}
	return answer
}

func (t routeTable) portVerdict(policy proxy.Policy, address netip.Addr, countryOf countryLookup) RouteVerdict {
	direction, decided := policy.Decide(address)
	switch {
	case !decided:
		return RouteVerdict{Direction: string(direction), Reason: reasonDefault}
	case direction != dnsroute.DirectionBlock:
		return t.attribute(address, direction, countryOf)
	}
	if refused, found := t.refusedByAddress(address); found {
		return refused
	}
	return t.byCountry(address, dnsroute.DirectionBlock, countryOf)
}

// refusedByAddress names the address rule refusing [address], when the narrowest
// holding it refuses.
func (t routeTable) refusedByAddress(address netip.Addr) (RouteVerdict, bool) {
	rule, found := t.writtenRuleOf(address)
	if !found || rule.direction != dnsroute.DirectionBlock {
		return RouteVerdict{}, false
	}
	return RouteVerdict{
		Direction: string(dnsroute.DirectionBlock),
		Reason:    reasonRule,
		Rule:      &RouteRule{Kind: string(dnsroute.KindIP), Value: rule.prefix.String()},
	}, true
}

func (t routeTable) byCountry(address netip.Addr, direction dnsroute.Direction, countryOf countryLookup) RouteVerdict {
	if country, found := countryOf(address); found && countryDirectionOf(country.Direction) == direction {
		return RouteVerdict{
			Direction: string(direction),
			Reason:    reasonRule,
			Rule:      &RouteRule{Kind: string(dnsroute.KindGeoIP), Value: country.Code},
		}
	}
	return RouteVerdict{Direction: string(direction), Reason: reasonDefault}
}

// writtenRuleOf is the narrowest written address rule holding [address], the
// first written on a tie, as the classifier picks.
func (t routeTable) writtenRuleOf(address netip.Addr) (writtenRule, bool) {
	var best writtenRule
	found := false
	for _, rule := range t.written {
		if rule.prefix.Contains(address) && (!found || rule.prefix.Bits() > best.prefix.Bits()) {
			best, found = rule, true
		}
	}
	return best, found
}

func (t routeTable) carriesNoV6() bool {
	for _, prefix := range t.allowed {
		if prefix.Addr().Is6() {
			return false
		}
	}
	return true
}

func countryDirectionOf(direction geoip.Direction) dnsroute.Direction {
	switch direction {
	case geoip.PastTunnel:
		return dnsroute.DirectionBypass
	case geoip.Refused:
		return dnsroute.DirectionBlock
	default:
		return dnsroute.DirectionTunnel
	}
}

func ruled(rule *dnsroute.Rule) RouteVerdict {
	return RouteVerdict{
		Direction: string(rule.Direction),
		Reason:    reasonRule,
		Rule:      &RouteRule{Kind: string(rule.Kind), Value: rule.Value},
	}
}

// longest is the narrowest of [prefixes] holding [address].
func longest(prefixes []netip.Prefix, address netip.Addr) (netip.Prefix, bool) {
	var best netip.Prefix
	found := false
	for _, prefix := range prefixes {
		if prefix.Contains(address) && (!found || prefix.Bits() > best.Bits()) {
			best, found = prefix, true
		}
	}
	return best, found
}
