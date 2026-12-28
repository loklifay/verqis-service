package tunnel

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"go4.org/netipx"
	"verqis-service/internal/addrlist"
	"verqis-service/internal/dnsroute"
	"verqis-service/internal/flowcond"
	"verqis-service/internal/geoip"
	"verqis-service/internal/geostore"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis.local/netkit/dnsrecord"
	"verqis.local/netkit/dnswire"
	"verqis.local/netkit/geotable"
	"verqis.local/netkit/localnet"
	"verqis.local/netkit/rulelist"
)

// NameRouting is the name half of the client policy: what the WireGuard family
// cannot route on until something looks a name up.
type NameRouting struct {
	Rules dnsroute.Rules

	// Upstream is where the observing resolver forwards to: the servers of the config.
	Upstream []string

	// Probed are resolvers the client asks about through the tunnel and never
	// forwards to. They stay reachable there as [NameRouting.Upstream] does.
	Probed []string

	// PlainNames are zones the server catches only in a plain query inside the
	// tunnel, asked so at [NameRouting.Upstream] whatever the transport.
	PlainNames []string

	// Listen is the tunnel's own address, so the port is ours and no local resolver
	// is in the way.
	Listen netip.Addr

	// TunnelPrefixes are AllowedIPs as prefixes, filled only when
	// [NameRouting.OwnsRoutes].
	TunnelPrefixes []netip.Prefix

	// BypassLocalNetwork alone makes the routes ours, and needs no resolver.
	BypassLocalNetwork bool

	// LocalNetworks is the set the client sends past the tunnel as local. Nil means the built-in scopes.
	LocalNetworks []netip.Prefix

	// TunnelSubnets are the tunnel's own networks, kept inside a bypassed local range.
	TunnelSubnets []netip.Prefix

	// KeptResolvers are the resolvers the client keeps in the tunnel past the
	// LAN bypass, such as AmneziaDNS. Nil is a config saved before the client named them.
	KeptResolvers []netip.Prefix

	// BypassIpv6 sends the second family past the tunnel, which alone makes the routes ours.
	BypassIpv6 bool

	// OnlyIPv4 is a tunnel with no address of IPv6, which then carries none.
	OnlyIPv4 bool

	// AppInclude keeps only the chosen applications inside the tunnel. See [NameRouting.Metric].
	AppInclude bool

	// AppExclude sends the chosen applications past the tunnel. Either list makes
	// the routes ours, as blockAll of amneziawg-windows beats the driver's permits.
	AppExclude bool

	// BypassPrefixes are what the kill switch must permit past the tunnel.
	BypassPrefixes []netip.Prefix

	// ConnectedLocalNetworks are local networks in no other list. They leave past
	// the tunnel only where the networks under it hold them.
	ConnectedLocalNetworks []netip.Prefix

	// LocalRoutes are local networks in no other list either. They leave past
	// the tunnel through their gateway while an adapter stands near it.
	LocalRoutes []route.LocalRoute

	// IncludedOnly means the peer accepts only the split list, which may be empty.
	IncludedOnly bool

	// SplitSites is a list of sites turned on in either mode, empty or not.
	// It makes the routes ours.
	SplitSites bool

	// Kept holds the routes ours after the config stopped needing them: `Table = off`
	// is not lifted while the session is up.
	Kept bool

	// RefusedPrefixes are the refused addresses and countries, filled whether or
	// not the routes are ours. Refused names are added by the observer.
	RefusedPrefixes []netip.Prefix

	// Countries as they arrived, turned into prefixes once the table is read.
	Countries []geoip.Country

	// HeldRefusals are the addresses and countries refused only for the flows a
	// rule holds to, filled as [NameRouting.RefusedPrefixes] is. Held names are added by the observer.
	HeldRefusals []flowcond.Refusal

	// HeldCountries are the countries of [NameRouting.HeldRefusals] as they arrived.
	HeldCountries []heldCountry

	// LocalResolver asks a bypassed name at its interface's resolver.
	LocalResolver bool

	// LocalNames sends the zones only the local network answers to its resolver.
	// It raises the resolver on its own.
	LocalNames bool

	// ResolverRules name a resolver per name. They raise the resolver on their own.
	ResolverRules dnsroute.ResolverRules

	// Records are the names the resolver answers itself. They raise it on their own.
	Records dnsrecord.Records

	// Transport is how the config's servers are reached. An encrypted one raises the resolver.
	Transport dnsroute.Transport

	// SystemDNS leaves names to the resolvers of the network under the tunnel: the
	// adapter gets no DNS and they are reached past the tunnel on the DNS ports alone.
	SystemDNS bool
}

// followsNetwork answers whether part of the bypass depends on the network under
// the tunnel, and so moves with it.
func (n NameRouting) followsNetwork() bool {
	return len(n.ConnectedLocalNetworks) > 0 || len(n.LocalRoutes) > 0
}

// followedNetworks are the local networks the client named whose share of the
// bypass the network under the tunnel decides.
func (n NameRouting) followedNetworks() []netip.Prefix {
	networks := slices.Clone(n.ConnectedLocalNetworks)
	for _, local := range n.LocalRoutes {
		networks = append(networks, local.Network)
	}
	return networks
}

// OwnsRoutes answers whether the tunnel is raised with `Table = off`, which is
// needed when anything leaves past the tunnel: with a default route
// amneziawg-windows installs blockAll and refuses the bypass traffic.
func (n NameRouting) OwnsRoutes() bool {
	return n.Kept || n.SystemDNS || n.SplitSites ||
		n.BypassLocalNetwork || n.AppInclude || n.AppExclude || n.BypassIpv6 ||
		n.anyCountryBypasses() ||
		(n.RoutesNames() && n.Rules.AnyBypass()) ||
		(n.ResolverRules.AsksNetwork() && n.canResolve()) ||
		n.AnsweredInto()
}

// AnsweredInto answers whether a country or an answered name outside an including
// split list goes into the tunnel. The peer must then accept everything.
func (n NameRouting) AnsweredInto() bool {
	return n.IncludedOnly &&
		(n.anyCountryGoes(geoip.IntoTunnel) || (n.RoutesNames() && n.Rules.AnyTunnel()))
}

func (n NameRouting) anyCountryBypasses() bool {
	return n.anyCountryGoes(geoip.PastTunnel)
}

func (n NameRouting) anyCountryIsRefused() bool {
	return n.anyCountryGoes(geoip.Refused)
}

func (n NameRouting) anyCountryGoes(direction geoip.Direction) bool {
	for _, country := range n.Countries {
		if country.Direction == direction {
			return true
		}
	}
	return false
}

// Refuses answers whether the session opens a refusal set. A name rule counts only
// where the resolver runs.
func (n NameRouting) Refuses() bool {
	return len(n.RefusedPrefixes) > 0 || len(n.HeldRefusals) > 0 ||
		(n.Rules.AnyRefusal() && n.canResolve())
}

// refusals is what the refusal set opens with, before any name is answered.
func (n NameRouting) refusals() killswitch.Refusals {
	return killswitch.Refusals{Networks: n.RefusedPrefixes, Held: n.HeldRefusals}
}

// Route metrics: zero where the tunnel is the default path, above any physical
// interface when only chosen applications are inside.
const (
	tunnelRouteMetric   uint32 = 0
	fallbackRouteMetric        = route.FallbackMetric
)

func (n NameRouting) Metric() uint32 {
	if n.AppInclude {
		return fallbackRouteMetric
	}
	return tunnelRouteMetric
}

// GuardsNames answers whether names are kept on the tunnel resolvers: needed
// once `Table = off` drops blockDNS, but not in the include mode, whose default
// path is the open network.
func (n NameRouting) GuardsNames() bool {
	return n.OwnsRoutes() && !n.AppInclude
}

func (n NameRouting) RoutesNames() bool {
	return !n.Rules.Empty() && n.canResolve()
}

// NeedsResolver answers whether the session raises its own resolver: for name
// rules, resolver rules, own records, an encrypted transport or local names,
// given somewhere to listen and forward to.
func (n NameRouting) NeedsResolver() bool {
	return (!n.Rules.Empty() || !n.ResolverRules.Empty() || !n.Records.Empty() || n.Transport.Encrypted() ||
		n.LocalNames) && n.canResolve()
}

func (n NameRouting) canResolve() bool {
	return n.Listen.IsValid() && len(n.Upstream) > 0
}

// RuleDestinations are the routes rules lay into the tunnel for every program,
// the defaults left out.
func (n NameRouting) RuleDestinations() []netip.Prefix {
	return withoutDefaults(n.TunnelPrefixes)
}

// withoutDefaults is a copy of [prefixes] but the `/0` of either family.
func withoutDefaults(prefixes []netip.Prefix) []netip.Prefix {
	destinations := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix.Bits() > 0 {
			destinations = append(destinations, prefix)
		}
	}
	return destinations
}

func (n NameRouting) resolverRoutes() []netip.Prefix {
	resolvers := addrlist.Parse(n.Upstream)
	routes := make([]netip.Prefix, 0, len(resolvers))
	for _, resolver := range resolvers {
		routes = append(routes, netip.PrefixFrom(resolver, resolver.BitLen()))
	}
	return routes
}

// privateResolvers are host routes for the resolvers inside a LAN bypass range,
// such as AmneziaDNS at 172.29.172.254 inside 172.16.0.0/12.
func (n NameRouting) privateResolvers() []netip.Prefix {
	if n.KeptResolvers != nil {
		return n.KeptResolvers
	}
	// A config saved before the client named them.
	local := n.LocalNetworks
	if len(local) == 0 {
		local = route.LocalScopes()
	}
	routes := make([]netip.Prefix, 0, len(n.Upstream)+len(n.Probed))
	for _, resolver := range addrlist.Parse(slices.Concat(n.Upstream, n.Probed)) {
		if !slices.ContainsFunc(local, func(prefix netip.Prefix) bool { return prefix.Contains(resolver) }) {
			continue
		}
		routes = append(routes, netip.PrefixFrom(resolver, resolver.BitLen()))
	}
	return routes
}

// localTunnelSubnets are the tunnel's own networks a bypassed local range holds.
func (n NameRouting) localTunnelSubnets() []netip.Prefix {
	local := n.LocalNetworks
	if len(local) == 0 {
		local = route.LocalScopes()
	}
	kept := make([]netip.Prefix, 0, len(n.TunnelSubnets))
	for _, subnet := range n.TunnelSubnets {
		if slices.ContainsFunc(local, func(prefix netip.Prefix) bool { return prefix.Overlaps(subnet) }) {
			kept = append(kept, subnet)
		}
	}
	return kept
}

// keptInTunnel is what the LAN bypass must not take: the session's private
// resolvers and the tunnel's own networks, both held by a longer prefix.
func (n NameRouting) keptInTunnel() []netip.Prefix {
	return slices.Concat(n.privateResolvers(), n.localTunnelSubnets())
}

func (n NameRouting) upstream() dnsroute.Upstream {
	return dnsroute.Upstream{
		Servers:   n.Upstream,
		Transport: n.Transport,
		Records:   n.Records,
		Rules:     n.ResolverRules,
		InTheOpen: dnswire.NewInTheOpen(n.PlainNames),
		Local:     n.LocalResolver,
		Zones:     n.localZones(),
		OnlyIPv4:  n.OnlyIPv4,
		Through:   route.TunnelControl(),
	}
}

// localZones owns the reverse zones of the fixed local networks, except the
// addresses the tunnel holds by a longer prefix: its own ranges and the
// session's private resolvers.
func (n NameRouting) localZones() *localnet.Zones {
	if !n.LocalNames {
		return nil
	}
	networks := n.LocalNetworks
	if len(networks) == 0 {
		networks = route.LocalScopes()
	}
	return localnet.NewZones(networks,
		slices.Concat(withoutDefaults(n.TunnelPrefixes), n.keptInTunnel()))
}

// Resolvers is the tunnel's DNS line as addresses, what [dnsLine] writes and the
// DNS guard permits. Under [SystemDNS] the line is empty.
func (n NameRouting) Resolvers() []netip.Addr {
	if n.SystemDNS {
		return nil
	}
	if n.NeedsResolver() && n.Listen.IsValid() {
		// The guard always lets the service's own upstream through.
		return []netip.Addr{n.Listen}
	}
	return addrlist.Parse(n.Upstream)
}

// EncryptedUpstream is what the resolver must reach on 443 or 853, permitted to
// this process alone. Nil under the plain transport.
func (n NameRouting) EncryptedUpstream() []netip.Addr {
	if !n.Transport.Encrypted() || !n.NeedsResolver() {
		return nil
	}
	return addrlist.Parse(n.Upstream)
}

// routingWithCountriesOf is [nameRoutingOf] with the prefixes of the countries it names.
func routingWithCountriesOf(document map[string]any) (NameRouting, error) {
	return routingWithCountriesUnder(document, false)
}

// routingWithCountriesUnder is [routingWithCountriesOf] for a session that owns its
// routes already when [kept]: it goes on owning them.
func routingWithCountriesUnder(document map[string]any, kept bool) (NameRouting, error) {
	routing, err := nameRoutingUnder(document, kept)
	if err != nil {
		return NameRouting{}, err
	}
	err = routing.addCountryPrefixes(
		splitMode(document) == splitExclude && hasPrefix(document["splitTunnelSites"]),
		writtenAddressesOf(document),
	)
	if err != nil {
		return NameRouting{}, err
	}
	return routing, nil
}

// nameRoutingOf reads the plan out of a decoded client document. A list that
// cannot be read is left to fail the start, which reads the plan again.
func nameRoutingOf(document map[string]any) NameRouting {
	routing, _ := nameRoutingUnder(document, false)
	return routing
}

func nameRoutingUnder(document map[string]any, kept bool) (NameRouting, error) {
	protocol := field(document, "protocol")
	if protocol != protocolAwg && protocol != protocolWireGuard {
		return NameRouting{}, nil
	}
	data, ok := jsondoc.ProtocolData(document, protocol)
	if !ok {
		return NameRouting{}, nil
	}

	bypassLocalNetwork := boolField(document, "bypassLocalNetwork")
	apps := appSplitOf(document)
	appInclude := apps.Mode == "include"
	appExclude := apps.Mode == "exclude"
	bypassIPv6 := bypassesIPv6(data)
	rules, dropped := readRules(document["domainRules"])
	for _, reason := range dropped {
		logging.Printf("name routing: %v", reason)
	}
	if err := readRuleLists(rules); err != nil {
		return NameRouting{}, err
	}
	if err := readCategories(rules); err != nil {
		return NameRouting{}, err
	}
	resolverRules := dnsroute.NameResolvers(
		resolverRuleList(document["resolverRules"]),
	)
	transport, systemDNS := resolverPlanOf(document)
	records := dnsrecord.New(dnsRecordList(document["dnsRecords"]))
	if systemDNS {
		resolverRules = dnsroute.NameResolvers(nil)
		records = dnsrecord.Records{}
	}
	mode := splitMode(document)
	listed := hasPrefix(document["splitTunnelSites"])
	if len(rules) == 0 && resolverRules.Empty() && records.Empty() && !transport.Encrypted() &&
		!bypassLocalNetwork && !appInclude && !appExclude && !bypassIPv6 &&
		!systemDNS && mode == splitDisabled && !kept {
		return NameRouting{}, nil
	}

	// No upstream leaves no resolver to raise.
	upstream := make([]string, 0, 2)
	for _, key := range []string{"dns1", "dns2"} {
		if value := field(document, key); value != "" && !systemDNS {
			upstream = append(upstream, value)
		}
	}

	listen, _ := netip.ParseAddr(addressOf(field(data, "client_ip")))
	routing := NameRouting{
		Rules: dnsroute.NameRules(
			rules,
			dnsroute.Direction(field(document, "splitTunnelDefault")),
		),
		Upstream:           upstream,
		Probed:             stringList(document["probedResolvers"]),
		PlainNames:         stringList(document["plainDnsNames"]),
		Listen:             listen,
		BypassLocalNetwork: bypassLocalNetwork,
		LocalNetworks:      prefixList(document["localNetworks"]),
		TunnelSubnets:      prefixList(document["tunnelSubnets"]),
		KeptResolvers:      prefixList(document["keptResolvers"]),
		AppInclude:         appInclude,
		AppExclude:         appExclude,
		BypassIpv6:         bypassIPv6,
		OnlyIPv4:           !holdsIPv6(field(data, "client_ip")),
		LocalResolver:      boolField(document, "resolveBypassLocally") && !systemDNS,
		LocalNames:         bypassLocalNetwork && !boolField(document, "tunnelOnlyDns") && !systemDNS,
		ResolverRules:      resolverRules,
		Records:            records,
		Transport:          transport,
		SystemDNS:          systemDNS,
		Countries:          countryList(rules),
		RefusedPrefixes:    refusedPrefixes(rules),
		HeldRefusals:       heldAddressRefusals(rules),
		HeldCountries:      heldCountryList(rules),
		IncludedOnly:       mode == splitInclude,
		SplitSites:         mode != splitDisabled,
		Kept:               kept,
	}
	// An including list with no address means names or countries alone go into the tunnel.
	listsNothing := mode == splitInclude && !listed
	if listsNothing && !routing.AnsweredInto() {
		routing.IncludedOnly = false
		routing.SplitSites = false
		mode = splitDisabled
		listsNothing = false
	}
	if routing.OwnsRoutes() {
		// A config naming no addresses is refused by the tunnel builder.
		if prefixes, err := allowedPrefixesFor(document, data); err == nil && !listsNothing {
			routing.TunnelPrefixes = prefixes
		}
		if appInclude {
			routing.TunnelPrefixes = includedRoutes(document, data, routing)
		}
		if mode == splitExclude {
			routing.BypassPrefixes = splitSitesOf(document)
		}
		// An including list leaves the local networks past the tunnel already.
		if bypassLocalNetwork && mode != splitInclude {
			routing.ConnectedLocalNetworks = prefixList(document["connectedLocalNetworks"])
			routing.LocalRoutes = localRoutesOf(document["localNetworkRoutes"], routing.LocalNetworks)
		}
		// An including list of programs carries every resolver already.
		if bypassLocalNetwork && !appInclude {
			routing.TunnelPrefixes = append(routing.TunnelPrefixes, routing.keptInTunnel()...)
		}
		if bypassIPv6 {
			routing.BypassPrefixes = append(routing.BypassPrefixes, everythingV6)
		}
	}
	return routing, nil
}

// includedRoutes is the tunnel's share under an including list of programs: the
// config's own addresses, and what rules send into it for every program, its
// resolvers among them.
func includedRoutes(document map[string]any, data map[string]any, routing NameRouting) []netip.Prefix {
	routes, _ := declaredPrefixes(data)
	if splitMode(document) == splitInclude {
		routes = append(routes, splitSitesOf(document)...)
	}
	return uniquePrefixes(append(routes, routing.resolverRoutes()...))
}

// uniquePrefixes keeps the first of each prefix: a resolver is often a listed
// site too, and Windows refuses the same route twice.
func uniquePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(prefixes))
	kept := prefixes[:0]
	for _, prefix := range prefixes {
		prefix = prefix.Masked()
		if !seen[prefix] {
			seen[prefix] = true
			kept = append(kept, prefix)
		}
	}
	return kept
}

// addCountryPrefixes adds the countries' prefixes, less what [written] holds:
// refused ones always, the rest only when the routes are ours. Listed and held countries are
// read from one table under one pin. Under an excluding [complement], tunnel pieces inside a bypassed country go.
func (n *NameRouting) addCountryPrefixes(complement bool, written writtenAddresses) error {
	routes := n.OwnsRoutes()
	var listed []geoip.Country
	if len(n.Countries) > 0 && (routes || n.anyCountryIsRefused()) {
		listed = n.Countries
	}
	wanted := slices.Clone(listed)
	for _, held := range n.HeldCountries {
		wanted = append(wanted, held.country)
	}
	if len(wanted) == 0 {
		return nil
	}
	started := time.Now()
	release := geostore.Pin()
	table, err := geoip.Read(geoipTablePath, wanted)
	release()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCountryTable, err)
	}
	n.addHeldCountries(table, written)
	if len(listed) == 0 {
		return nil
	}
	sets := written.cut(table.Sets(listed))
	logging.Printf("name routing: %d country prefixes into the tunnel, %d past it, %d refused, read in %s",
		len(sets.Tunnel), len(sets.Bypass), len(sets.Refused), took(started))
	n.RefusedPrefixes = append(n.RefusedPrefixes, sets.Refused...)
	if routes {
		if complement {
			n.TunnelPrefixes = withoutPrefixesInside(n.TunnelPrefixes, sets.Bypass)
		}
		n.TunnelPrefixes = append(n.TunnelPrefixes, sets.Tunnel...)
		n.BypassPrefixes = append(n.BypassPrefixes, sets.Bypass...)
	}
	return nil
}

// addHeldCountries refuses the flows a rule holds to in each held country, less
// every address a plain address rule writes, as a refused country gives them up.
func (n *NameRouting) addHeldCountries(table *geoip.Table, written writtenAddresses) {
	cut := slices.Concat(written.tunnel, written.bypass)
	for _, held := range n.HeldCountries {
		for _, prefix := range withoutAddressesOf(table.PrefixesOf(held.country), cut) {
			n.HeldRefusals = append(n.HeldRefusals, flowcond.Refusal{Prefix: prefix, When: held.when})
		}
	}
}

// withoutPrefixesInside is [prefixes] less those lying wholly inside one of
// [outer], walked by the widenings of each prefix as a country is tens of
// thousands of prefixes.
func withoutPrefixesInside(prefixes, outer []netip.Prefix) []netip.Prefix {
	wanted := maskedSet(outer)
	kept := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !insideAny(prefix, wanted) {
			kept = append(kept, prefix)
		}
	}
	return kept
}

// overlapping is [prefixes] less those sharing no address with any of [others],
// each way walked by widenings, as both sides can be a country.
func overlapping(prefixes, others []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 || len(others) == 0 {
		return nil
	}
	wanted, outer := maskedSet(prefixes), maskedSet(others)
	holding := make(map[netip.Prefix]struct{})
	for other := range outer {
		// A narrower one marks every prefix of the set that holds it.
		for bits := other.Bits(); bits >= 0; bits-- {
			wider, err := other.Addr().Prefix(bits)
			if err != nil {
				break
			}
			if _, found := wanted[wider]; found {
				holding[wider] = struct{}{}
			}
		}
	}
	kept := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		_, holds := holding[prefix.Masked()]
		if holds || insideAny(prefix, outer) {
			kept = append(kept, prefix)
		}
	}
	return kept
}

// writtenRule is an address rule of `domainRules`.
type writtenRule struct {
	prefix    netip.Prefix
	value     string
	direction dnsroute.Direction
}

func writtenRulesOf(document map[string]any) []writtenRule {
	return writtenRulesIn(ruleList(document["domainRules"]))
}

// writtenRulesIn reads them in written order, an unknown direction as the
// tunnel. A rule held to a protocol or ports decides only part of its flows, and is left out.
func writtenRulesIn(rules []dnsroute.Rule) []writtenRule {
	var written []writtenRule
	for _, rule := range rules {
		if rule.Kind != dnsroute.KindIP || !rule.When.Plain() {
			continue
		}
		value := strings.TrimSpace(rule.Value)
		prefix, ok := parsePrefix(value)
		if !ok {
			continue
		}
		direction := dnsroute.DirectionTunnel
		if rule.Direction == dnsroute.DirectionBypass || rule.Direction == dnsroute.DirectionBlock {
			direction = rule.Direction
		}
		written = append(written, writtenRule{prefix: prefix, value: value, direction: direction})
	}
	return written
}

// splitSitesOf is the split list as the longest written prefix decides it, as
// the classifier does. A refusal has no say, its filter outranks any route.
func splitSitesOf(document map[string]any) []netip.Prefix {
	sites := prefixList(document["splitTunnelSites"])
	listed := dnsroute.DirectionBypass
	switch splitMode(document) {
	case splitDisabled:
		return sites
	case splitInclude:
		listed = dnsroute.DirectionTunnel
	}
	written := slices.DeleteFunc(writtenRulesOf(document), func(rule writtenRule) bool {
		return rule.direction == dnsroute.DirectionBlock
	})
	for _, site := range sites {
		written = append(written, writtenRule{prefix: site, direction: listed})
	}
	return decidedByLength(written, listed)
}

// decidedByLength are the addresses whose narrowest prefix in [written] sends
// [toward]: each such prefix less the narrower ones of another direction it
// holds. The same prefix written twice goes the first way.
func decidedByLength(written []writtenRule, toward dnsroute.Direction) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{}, len(written))
	var own, other []netip.Prefix
	for _, rule := range written {
		if _, found := seen[rule.prefix]; found {
			continue
		}
		seen[rule.prefix] = struct{}{}
		if rule.direction == toward {
			own = append(own, rule.prefix)
		} else {
			other = append(other, rule.prefix)
		}
	}
	return sortedPrefixes(withHolesOf(own, other))
}

// writtenAddresses are the prefixes written by hand, by where each sends: the
// address rules and the split list. A country gives up each address one of
// another direction holds, whatever the lengths.
type writtenAddresses struct {
	tunnel, bypass []netip.Prefix
}

func writtenAddressesOf(document map[string]any) writtenAddresses {
	var written writtenAddresses
	for _, rule := range writtenRulesOf(document) {
		switch rule.direction {
		case dnsroute.DirectionBypass:
			written.bypass = append(written.bypass, rule.prefix)
		case dnsroute.DirectionTunnel:
			written.tunnel = append(written.tunnel, rule.prefix)
		}
	}
	switch splitMode(document) {
	case splitInclude:
		written.tunnel = append(written.tunnel, prefixList(document["splitTunnelSites"])...)
	case splitExclude:
		written.bypass = append(written.bypass, prefixList(document["splitTunnelSites"])...)
	}
	return written
}

// cut gives each country set up to the written prefixes of the other direction,
// a refused one to both, as a filter outranks any route.
func (w writtenAddresses) cut(sets geoip.Sets) geoip.Sets {
	return geoip.Sets{
		Tunnel:  withoutAddressesOf(sets.Tunnel, w.bypass),
		Bypass:  withoutAddressesOf(sets.Bypass, w.tunnel),
		Refused: withoutAddressesOf(sets.Refused, slices.Concat(w.tunnel, w.bypass)),
	}
}

// withoutAddressesOf is [prefixes] less every address of [cut]: one lying inside
// is dropped, one holding a narrower is split around it.
func withoutAddressesOf(prefixes, cut []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 || len(cut) == 0 {
		return prefixes
	}
	outer := maskedSet(cut)
	holes := holesIn(prefixes, outer)
	kept := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		masked := prefix.Masked()
		switch {
		case insideAny(masked, outer):
		case len(holes[masked]) > 0:
			kept = append(kept, around(masked, holes[masked])...)
		default:
			kept = append(kept, prefix)
		}
	}
	return kept
}

// withHolesOf is [prefixes] with the narrower of [cut] each holds taken out. One
// lying inside a cut is kept.
func withHolesOf(prefixes, cut []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 || len(cut) == 0 {
		return prefixes
	}
	holes := holesIn(prefixes, maskedSet(cut))
	if len(holes) == 0 {
		return prefixes
	}
	kept := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if inner := holes[prefix.Masked()]; len(inner) > 0 {
			kept = append(kept, around(prefix.Masked(), inner)...)
		} else {
			kept = append(kept, prefix)
		}
	}
	return kept
}

// holesIn maps each of [prefixes] to the narrower of [cut] it holds, found by
// the widenings of each cut rather than pairwise, as [prefixes] can be a country.
func holesIn(prefixes []netip.Prefix, cut map[netip.Prefix]struct{}) map[netip.Prefix][]netip.Prefix {
	own := maskedSet(prefixes)
	holes := map[netip.Prefix][]netip.Prefix{}
	for inner := range cut {
		for bits := inner.Bits() - 1; bits >= 0; bits-- {
			wider, err := inner.Addr().Prefix(bits)
			if err != nil {
				break
			}
			if _, found := own[wider]; found {
				holes[wider] = append(holes[wider], inner)
			}
		}
	}
	return holes
}

// around is [prefix] less [holes], which it holds.
func around(prefix netip.Prefix, holes []netip.Prefix) []netip.Prefix {
	var builder netipx.IPSetBuilder
	builder.AddPrefix(prefix)
	for _, hole := range holes {
		builder.RemovePrefix(hole)
	}
	set, err := builder.IPSet()
	if err != nil {
		return []netip.Prefix{prefix}
	}
	return set.Prefixes()
}

func maskedSet(prefixes []netip.Prefix) map[netip.Prefix]struct{} {
	set := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, prefix := range prefixes {
		set[prefix.Masked()] = struct{}{}
	}
	return set
}

func insideAny(prefix netip.Prefix, outer map[netip.Prefix]struct{}) bool {
	for bits := prefix.Bits(); bits >= 0; bits-- {
		wider, err := prefix.Addr().Prefix(bits)
		if err != nil {
			return false
		}
		if _, found := outer[wider]; found {
			return true
		}
	}
	return false
}

// geoipTablePath names the downloaded tables the XRay core reads too: the
// device's for an empty name, a provider's by digest. Replaceable in tests.
var geoipTablePath geoip.Paths = func(table string) string {
	if table == "" {
		return geostore.TablePath(geostore.GeoipName)
	}
	return geostore.ExtraPath(geostore.KindGeoip, table)
}

// geositeTablePath is [geoipTablePath] for the categories. Replaceable in tests.
var geositeTablePath = func(table string) string {
	if table == "" {
		return geostore.TablePath(geostore.GeositeName)
	}
	return geostore.ExtraPath(geostore.KindGeosite, table)
}

// readCategories gives each category rule its names out of the table it reads, and fails on a
// table it cannot read for the reason [readRuleLists] does. A code the table lacks holds none.
func readCategories(rules []dnsroute.Rule) error {
	codes := map[string][]string{}
	for _, rule := range rules {
		if rule.Kind == dnsroute.KindGeosite && rule.Value != "" {
			codes[rule.Table] = append(codes[rule.Table], rule.Value)
		}
	}
	if len(codes) == 0 {
		return nil
	}
	release := geostore.Pin()
	defer release()
	for table, wanted := range codes {
		found, err := geotable.LoadCategories(geositeTablePath(table), wanted)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrCategoryTable, err)
		}
		for index, rule := range rules {
			if rule.Kind == dnsroute.KindGeosite && rule.Table == table && found[rule.Value] != nil {
				rules[index].Category = found[rule.Value]
			}
		}
	}
	return nil
}

// ruleListPath names the stored list of a digest. Replaceable in tests.
var ruleListPath = geostore.RuleListPath

// readRuleLists gives each list rule what its file holds, and fails on a list
// the store does not hold whole, as a list dropped from the tunnel sends its names past it.
func readRuleLists(rules []dnsroute.Rule) error {
	for index, rule := range rules {
		if rule.Kind != dnsroute.KindList || rule.Value == "" {
			continue
		}
		path := ruleListPath(rule.Value)
		if path == "" {
			return fmt.Errorf("%w: a list rule names no file the store can hold", ErrRuleList)
		}
		set, err := rulelist.Load(path, rule.Value)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRuleList, err)
		}
		rules[index].Set = set
	}
	return nil
}

// countryList is the geoip half of what arrived in `domainRules`, the countries
// held to a protocol or ports left out.
func countryList(rules []dnsroute.Rule) []geoip.Country {
	var countries []geoip.Country
	for _, rule := range rules {
		if rule.Kind != dnsroute.KindGeoIP || !rule.When.Plain() {
			continue
		}
		code := strings.ToLower(strings.TrimSpace(rule.Value))
		if code == "" {
			continue
		}
		countries = append(countries, geoip.Country{
			Table:     rule.Table,
			Code:      code,
			Direction: countryDirection(rule.Direction),
		})
	}
	return countries
}

// countryDirection sends an unknown word into the tunnel, failing closed.
func countryDirection(direction dnsroute.Direction) geoip.Direction {
	switch direction {
	case dnsroute.DirectionBypass:
		return geoip.PastTunnel
	case dnsroute.DirectionBlock:
		return geoip.Refused
	default:
		return geoip.IntoTunnel
	}
}

// refusedPrefixes are the refused addresses of `domainRules`, less what a
// narrower address rule sends elsewhere.
func refusedPrefixes(rules []dnsroute.Rule) []netip.Prefix {
	return decidedByLength(writtenRulesIn(rules), dnsroute.DirectionBlock)
}

// heldCountry is a country refused for the flows [heldCountry.when] holds.
type heldCountry struct {
	country geoip.Country
	when    flowcond.Condition
}

// heldCountryList is the held half of the countries in `domainRules`. Only a
// refusal is held, [readRules] drops the rest.
func heldCountryList(rules []dnsroute.Rule) []heldCountry {
	var countries []heldCountry
	for _, rule := range rules {
		if rule.Kind != dnsroute.KindGeoIP || rule.When.Plain() {
			continue
		}
		code := strings.ToLower(strings.TrimSpace(rule.Value))
		if code == "" {
			continue
		}
		countries = append(countries, heldCountry{
			country: geoip.Country{Table: rule.Table, Code: code, Direction: geoip.Refused},
			when:    rule.When,
		})
	}
	return countries
}

// heldAddressRefusals are the address rules held to a protocol or ports, each less
// the narrower plain prefixes written inside it: those decide their own flows. A
// plain prefix of the same length cuts nothing, as there the held rule wins.
func heldAddressRefusals(rules []dnsroute.Rule) []flowcond.Refusal {
	var plain []netip.Prefix
	for _, rule := range writtenRulesIn(rules) {
		plain = append(plain, rule.prefix)
	}
	var refusals []flowcond.Refusal
	for _, rule := range rules {
		if rule.Kind != dnsroute.KindIP || rule.When.Plain() {
			continue
		}
		prefix, ok := parsePrefix(strings.TrimSpace(rule.Value))
		if !ok {
			continue
		}
		for _, piece := range withHolesOf([]netip.Prefix{prefix.Masked()}, plain) {
			refusals = append(refusals, flowcond.Refusal{Prefix: piece, When: rule.When})
		}
	}
	return refusals
}

var (
	everythingV4 = netip.MustParsePrefix("0.0.0.0/0")
	everythingV6 = netip.MustParsePrefix("::/0")
)

// bypassesIPv6 answers whether AllowedIPs claims all of IPv4 and none of IPv6.
func bypassesIPv6(data map[string]any) bool {
	prefixes, err := declaredPrefixes(data)
	if err != nil {
		return false
	}
	claimsV4 := false
	for _, prefix := range prefixes {
		if prefix.Bits() != 0 {
			continue
		}
		if !prefix.Addr().Is4() {
			return false
		}
		claimsV4 = true
	}
	return claimsV4
}

// holdsIPv6 answers whether an interface line names an address of IPv6.
func holdsIPv6(line string) bool {
	return slices.ContainsFunc(strings.Split(line, ","), func(entry string) bool {
		address, err := netip.ParseAddr(addressOf(strings.TrimSpace(entry)))
		return err == nil && address.Is6() && !address.Is4In6()
	})
}

// resolverPlanOf is how the WireGuard family reaches the config's servers.
// An unknown transport is kept and counts as encrypted, so the resolver refuses
// to start.
func resolverPlanOf(document map[string]any) (transport dnsroute.Transport, systemDNS bool) {
	transport, _ = dnsroute.ParseTransport(field(document, "dnsTransport"))
	if boolField(document, "systemDns") && !proxied(document) {
		return dnsroute.TransportPlain, true
	}
	return transport, false
}

// proxied: a proxy session resolves inside its own stack, from the config's
// servers, and carries no family of its own.
func proxied(document map[string]any) bool {
	_, ok := document["proxy"].(map[string]any)
	return ok
}

// The client writes it as a JSON boolean, which [jsondoc.Text] renders as text.
func boolField(source map[string]any, key string) bool {
	return field(source, key) == "true"
}

// intField answers zero for anything but a whole number.
func intField(source map[string]any, key string) int {
	value, err := strconv.Atoi(field(source, key))
	if err != nil {
		return 0
	}
	return value
}

func ruleList(value any) []dnsroute.Rule {
	rules, _ := readRules(value)
	return rules
}

// readRules reads `domainRules` and says, by kind and never by value, why each rule
// it dropped went: an unreadable condition, or a held one that does not refuse.
func readRules(value any) ([]dnsroute.Rule, []error) {
	list, ok := value.([]any)
	if !ok {
		return nil, nil
	}
	rules := make([]dnsroute.Rule, 0, len(list))
	var dropped []error
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		rule := dnsroute.Rule{
			Kind:      dnsroute.Kind(field(entry, "kind")),
			Value:     field(entry, "value"),
			Direction: dnsroute.Direction(field(entry, "direction")),
			Table:     field(entry, "table"),
		}
		when, err := flowcond.Parse(field(entry, "network"), field(entry, "ports"))
		if err != nil {
			dropped = append(dropped, fmt.Errorf("a %s rule was dropped: %w", rule.Kind, err))
			continue
		}
		if rule.Kind == dnsroute.KindList && !when.Plain() {
			dropped = append(dropped, fmt.Errorf("a list rule held to %s was dropped: a list is held to no protocol or ports", when))
			continue
		}
		if !when.Plain() && rule.Direction != dnsroute.DirectionBlock {
			dropped = append(dropped, fmt.Errorf("a %s rule held to %s was dropped: only a refusal is held to a protocol or ports here",
				rule.Kind, when))
			continue
		}
		rule.When = when
		rules = append(rules, rule)
	}
	return rules, dropped
}

// askNetwork is the word a rule names the resolvers of the network under the tunnel by.
const askNetwork = "network"

// resolverRuleList drops a rule whose resolver is neither [askNetwork] nor a literal
// address, keeping the rest.
func resolverRuleList(value any) []dnsroute.ResolverRule {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	rules := make([]dnsroute.ResolverRule, 0, len(list))
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		written := field(entry, "resolver")
		resolver, err := netip.ParseAddr(written)
		if err != nil && written != askNetwork {
			continue
		}
		rules = append(rules, dnsroute.ResolverRule{
			Kind:     dnsroute.Kind(field(entry, "kind")),
			Value:    field(entry, "value"),
			Resolver: resolver,
			Network:  written == askNetwork,
		})
	}
	return rules
}

// dnsRecordList reads `dnsRecords`, what cannot answer is dropped by [dnsrecord.New].
func dnsRecordList(value any) []dnsrecord.Record {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	records := make([]dnsrecord.Record, 0, len(list))
	for _, item := range list {
		if entry, ok := item.(map[string]any); ok {
			records = append(records, dnsrecord.Record{
				Name: field(entry, "name"),
				IPv4: field(entry, "ipv4"),
				IPv6: field(entry, "ipv6"),
			})
		}
	}
	return records
}

// dnsLine is the observing resolver alone wherever there is one: Windows asks
// the next server on the line once an answer takes over a second.
func dnsLine(document map[string]any, routing NameRouting) string {
	if routing.SystemDNS {
		return ""
	}
	if routing.NeedsResolver() {
		return routing.Listen.String()
	}
	return join(field(document, "dns1"), field(document, "dns2"))
}

// SessionTransport is the session's transport word as the config carries it,
// unknown words included.
func SessionTransport(raw []byte) string {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return ""
	}
	return sessionTransportOf(document)
}

func sessionTransportOf(document map[string]any) string {
	transport, _ := dnsroute.ParseTransport(field(document, "dnsTransport"))
	return string(transport)
}

func sessionResolversOf(document map[string]any) []string {
	line := dnsLine(document, nameRoutingOf(document))
	if line == "" {
		return nil
	}
	resolvers := strings.Split(line, ",")
	for index, resolver := range resolvers {
		resolvers[index] = strings.TrimSpace(resolver)
	}
	return resolvers
}

// addressOf takes the first entry of a wg0.conf Address line without its
// prefix. The resolver listens on it.
func addressOf(value string) string {
	if index := strings.IndexByte(value, ','); index >= 0 {
		value = value[:index]
	}
	if index := strings.IndexByte(value, '/'); index >= 0 {
		value = value[:index]
	}
	return strings.TrimSpace(value)
}

// localRoutesOf keeps the routes whose network is one of [local] and whose
// gateway, of the network's family, lies outside it.
func localRoutesOf(value any, local []netip.Prefix) []route.LocalRoute {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	var routes []route.LocalRoute
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		network, ok := parsePrefix(strings.TrimSpace(field(entry, "network")))
		if !ok {
			continue
		}
		gateway, err := netip.ParseAddr(strings.TrimSpace(field(entry, "gateway")))
		if err != nil {
			continue
		}
		gateway = gateway.Unmap()
		if gateway.Is4() != network.Addr().Is4() || network.Contains(gateway) ||
			!slices.Contains(local, network) {
			continue
		}
		routes = append(routes, route.LocalRoute{Network: network, Gateway: gateway})
	}
	return routes
}
