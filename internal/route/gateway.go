package route

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"verqis.local/netkit/localnet"
)

// Gateway is the way out of the machine: the interface a packet leaves by and
// the next hop it goes to.
type Gateway struct {
	LUID  uint64
	Index uint32

	NextHop netip.Addr

	// Metric includes the interface metric, where Windows puts the
	// cable-versus-radio difference.
	Metric uint32
}

// Physical is the way out of the machine with no tunnel in the way, and what
// the interface it leaves by was handed to resolve names with.
type Physical struct {
	// V4 and V6 are separate because a next hop belongs to a family. A machine without IPv6 has none.
	V4 Gateway
	V6 Gateway

	// Resolvers of the interface the machine stands on, empty when the network offers none.
	Resolvers []netip.Addr

	// Routes are what the adapters hold narrower than a default route, the
	// tunnel's and this service's own aside: a range one of them holds leaves by
	// it, as it would with no tunnel, not by the default route of another.
	Routes []ForeignRoute

	// Connected are the subnets of the adapters that are up, the tunnel's
	// aside: the local networks the client narrows leave only into these.
	Connected []Subnet

	// LinkLocal are the adapters that are up with an IPv6 link-local address,
	// the tunnel's aside: a gateway in fe80::/10 stands on one of them, which
	// no subnet of [Physical.Connected] can say.
	LinkLocal []LinkAdapter

	// LocalRoutes are the session's, not the machine's: networks the client
	// reaches through a gateway of their own on a subnet above.
	LocalRoutes []LocalRoute

	// Unread are the parts whose tables would not read: zero there is no answer.
	Unread Unread
}

// Unread marks parts of a [Physical] read as none because their tables failed.
type Unread uint8

const (
	UnreadV4 Unread = 1 << iota
	UnreadV6
	UnreadResolvers
	UnreadSubnets
)

// ErrNoGateway is a way out confirmed absent. Any other error from [PhysicalInterface]
// or [DefaultGateway] is a table that would not read.
var ErrNoGateway = errors.New("no default route")

// physicalFamilies answers the families that would not read and the error of
// a reading with neither family, a failed read before a confirmed absence.
func physicalFamilies(errV4, errV6 error) (Unread, error) {
	var unread Unread
	if errV4 != nil && !errors.Is(errV4, ErrNoGateway) {
		unread |= UnreadV4
	}
	if errV6 != nil && !errors.Is(errV6, ErrNoGateway) {
		unread |= UnreadV6
	}
	if errV4 == nil || errV6 == nil {
		return unread, nil
	}
	if unread&UnreadV4 == 0 {
		return unread, errV6
	}
	return unread, errV4
}

// Keeping is [p] with what would not read taken from [previous]. [Physical.Unread] still names those parts.
func (p Physical) Keeping(previous Physical) Physical {
	for _, family := range []struct {
		unread    Unread
		six       bool
		way, kept *Gateway
	}{{UnreadV4, false, &p.V4, &previous.V4}, {UnreadV6, true, &p.V6, &previous.V6}} {
		if p.Unread&family.unread == 0 {
			continue
		}
		*family.way = *family.kept
		p.Routes = slices.Clone(p.Routes)
		for _, held := range previous.Routes {
			if held.Prefix.Addr().Is6() == family.six {
				p.Routes = append(p.Routes, held)
			}
		}
	}
	if p.Unread&UnreadSubnets != 0 {
		p.Connected, p.LinkLocal = previous.Connected, previous.LinkLocal
	}
	return p
}

type Subnet struct {
	Prefix netip.Prefix
	LUID   uint64
	Index  uint32
}

// LinkAdapter is an interface by both names a zone may give it.
type LinkAdapter struct {
	LUID  uint64
	Index uint32
	Name  string
}

// LocalRoute is a network behind a gateway of the local network. An IPv6
// link-local gateway may carry a zone naming its adapter.
type LocalRoute struct {
	Network netip.Prefix
	Gateway netip.Addr
}

type Way struct {
	LUID    uint64
	NextHop netip.Addr
}

// ForeignRoute is a route the machine had before this service laid its own.
// An on-link one has an unspecified next hop.
type ForeignRoute struct {
	Prefix netip.Prefix
	Way
	// Index names the interface for a socket pinned to it.
	Index  uint32
	Metric uint32
}

// Interface is the one the machine leaves by, IPv4 first, or the zero value.
func (p Physical) Interface() Gateway {
	if p.V4.Found() {
		return p.V4
	}
	return p.V6
}

// SameWayOut ignores the metrics: Windows recomputes them on its own, and a
// route laid by the next hop does not care.
func (p Physical) SameWayOut(other Physical) bool {
	return p.V4.LUID == other.V4.LUID && p.V4.NextHop == other.V4.NextHop &&
		p.V6.LUID == other.V6.LUID && p.V6.NextHop == other.V6.NextHop
}

// SameRoutes ignores the metrics as [SameWayOut] does, except where they hand
// a prefix [RouteHolding] would pick to another of the routes declaring it.
func (p Physical) SameRoutes(other Physical) bool {
	if slices.Equal(p.Routes, other.Routes) {
		return true
	}
	if !slices.EqualFunc(p.Routes, other.Routes, func(left, right ForeignRoute) bool {
		return left.Prefix == right.Prefix && left.Way == right.Way
	}) {
		return false
	}
	mine, theirs := p.holders(), other.holders()
	for prefix, way := range mine {
		if theirs[prefix] != way {
			return false
		}
	}
	return true
}

// holders is the way [RouteHolding] picks for each prefix of
// [Physical.Routes], in one pass: it is the cheapest route of exactly that
// prefix, the first of two as cheap.
func (p Physical) holders() map[netip.Prefix]Way {
	holders := make(map[netip.Prefix]Way, len(p.Routes))
	metrics := make(map[netip.Prefix]uint32, len(p.Routes))
	for _, held := range p.Routes {
		prefix := held.Prefix.Masked()
		if metric, found := metrics[prefix]; found && held.Metric >= metric {
			continue
		}
		holders[prefix], metrics[prefix] = held.Way, held.Metric
	}
	return holders
}

// SameSubnets answers whether the machine stands on the same networks by the
// same adapters.
func (p Physical) SameSubnets(other Physical) bool {
	return slices.Equal(p.Connected, other.Connected) && slices.Equal(p.LinkLocal, other.LinkLocal)
}

// ConnectedPrefixes are [Physical.Connected] without the adapters, each once.
func (p Physical) ConnectedPrefixes() []netip.Prefix {
	return subnetPrefixes(p.Connected)
}

// WithLocalRoutes is [p] under a session's [routes].
func (p Physical) WithLocalRoutes(routes []LocalRoute) Physical {
	p.LocalRoutes = routes
	return p
}

// WayFor is how [prefix] leaves past the tunnel: through the gateway a local route names for it
// where an adapter stands near that gateway, then by the route that holds it, and by the default
// route of its family only where neither does.
func (p Physical) WayFor(prefix netip.Prefix) (Way, bool) {
	if way, _, _, found := p.ThroughGateway(prefix); found {
		return way, true
	}
	if held, found := p.RouteHolding(prefix); found {
		return held.Way, true
	}
	gateway := p.V6
	if prefix.Addr().Is4() {
		gateway = p.V4
	}
	if !gateway.Found() {
		return Way{}, false
	}
	return Way{LUID: gateway.LUID, NextHop: gateway.NextHop}, true
}

// UplinkFor is the interface [server] is dialled through past the tunnel: the narrowest
// of [Physical.Routes] holding it, as with no tunnel, else the default route of its family.
func (p Physical) UplinkFor(server netip.Addr) (Gateway, bool) {
	host := server.Unmap()
	if held, found := p.RouteHolding(netip.PrefixFrom(host, host.BitLen())); found {
		return Gateway{LUID: held.LUID, Index: held.Index, NextHop: held.NextHop, Metric: held.Metric}, true
	}
	way := p.V4
	if host.Is6() {
		way = p.V6
	}
	return way, way.Found()
}

// Interfaces are every one traffic past the tunnel may leave by for the
// internet: those of the default routes, and of a narrower route that reaches
// past the local scopes.
func (p Physical) Interfaces() []uint32 {
	var narrower []uint32
	for _, held := range p.Routes {
		if held.Index != p.V4.Index && held.Index != p.V6.Index && !onLinkScope(held.Prefix) {
			narrower = append(narrower, held.Index)
		}
	}
	slices.Sort(narrower)
	return append([]uint32{p.V4.Index, p.V6.Index}, slices.Compact(narrower)...)
}

// ThroughGateway is the way to [prefix] where the narrowest of [Physical.LocalRoutes] holding it names a gateway.
// [named] says one does, [found] that an adapter stands on a subnet holding it, [index] names that adapter.
// The narrowest subnet wins, the lower index breaking a tie. A link-local gateway stands on its zone's adapter.
func (p Physical) ThroughGateway(prefix netip.Prefix) (way Way, index uint32, named, found bool) {
	local, named := p.localRouteHolding(prefix)
	if !named {
		return Way{}, 0, false, false
	}
	way, index, found = p.wayTo(local.Gateway)
	return way, index, true, found
}

// wayTo is the adapter standing near [gateway], as [Physical.ThroughGateway] picks it.
func (p Physical) wayTo(gateway netip.Addr) (way Way, index uint32, found bool) {
	if gateway.Is6() && gateway.IsLinkLocalUnicast() {
		adapter, found := p.linkLocalAdapter(gateway.Zone())
		if !found {
			return Way{}, 0, false
		}
		return Way{LUID: adapter.LUID, NextHop: gateway.WithZone("")}, adapter.Index, true
	}
	var near Subnet
	for _, subnet := range p.Connected {
		if !subnet.Prefix.Contains(gateway) {
			continue
		}
		narrower := subnet.Prefix.Bits() > near.Prefix.Bits()
		lower := subnet.Prefix.Bits() == near.Prefix.Bits() && subnet.Index < near.Index
		if !found || narrower || lower {
			near, found = subnet, true
		}
	}
	if !found {
		return Way{}, 0, false
	}
	return Way{LUID: near.LUID, NextHop: gateway}, near.Index, true
}

// linkLocalAdapter is the adapter [zone] names by index or name, the only one whose name
// differs in case where none is spelled so. Any of several would be a guess.
func (p Physical) linkLocalAdapter(zone string) (LinkAdapter, bool) {
	if zone == "" {
		return p.onlyLinkLocal(func(LinkAdapter) bool { return true })
	}
	if index, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return p.onlyLinkLocal(func(adapter LinkAdapter) bool { return adapter.Index == uint32(index) })
	}
	if exact, found := p.onlyLinkLocal(func(adapter LinkAdapter) bool { return adapter.Name == zone }); found {
		return exact, true
	}
	return p.onlyLinkLocal(func(adapter LinkAdapter) bool { return strings.EqualFold(adapter.Name, zone) })
}

func (p Physical) onlyLinkLocal(named func(LinkAdapter) bool) (only LinkAdapter, found bool) {
	for _, adapter := range p.LinkLocal {
		if !named(adapter) {
			continue
		}
		if found {
			return LinkAdapter{}, false
		}
		only, found = adapter, true
	}
	return only, found
}

// ReachableLocalNetworks are the networks of the local routes an adapter
// stands near the gateway of: they leave past the tunnel on this network, the
// rest wherever the remaining routes send them. LAN-03
func (p Physical) ReachableLocalNetworks() []netip.Prefix {
	reachable, _ := p.localRoutesByReach()
	return reachable
}

// UnreachableGateways are the local routes no adapter stands near.
func (p Physical) UnreachableGateways() []LocalRoute {
	_, unreachable := p.localRoutesByReach()
	return unreachable
}

// localRoutesByReach judges each local route by the gateway [Physical.ThroughGateway] takes for its
// network, which is that of the first route naming the same network.
func (p Physical) localRoutesByReach() (reachable []netip.Prefix, unreachable []LocalRoute) {
	reached := make(map[netip.Prefix]bool, len(p.LocalRoutes))
	for _, local := range p.LocalRoutes {
		network := local.Network.Masked()
		found, judged := reached[network]
		if !judged {
			_, _, found = p.wayTo(local.Gateway)
			reached[network] = found
		}
		if found {
			reachable = append(reachable, local.Network)
		} else {
			unreachable = append(unreachable, local)
		}
	}
	return reachable, unreachable
}

func (p Physical) localRouteHolding(prefix netip.Prefix) (LocalRoute, bool) {
	var holding LocalRoute
	found := false
	for _, local := range p.LocalRoutes {
		if local.Network.Bits() > prefix.Bits() || !local.Network.Contains(prefix.Addr()) {
			continue
		}
		if !found || local.Network.Bits() > holding.Network.Bits() {
			holding, found = local, true
		}
	}
	return holding, found
}

// RouteHolding is the narrowest of [Physical.Routes] that holds the whole of
// [prefix], the cheaper of two as narrow.
func (p Physical) RouteHolding(prefix netip.Prefix) (ForeignRoute, bool) {
	var holding ForeignRoute
	found := false
	for _, held := range p.Routes {
		if held.Prefix.Bits() > prefix.Bits() || !held.Prefix.Contains(prefix.Addr()) {
			continue
		}
		narrower := held.Prefix.Bits() > holding.Prefix.Bits()
		cheaper := held.Prefix.Bits() == holding.Prefix.Bits() && held.Metric < holding.Metric
		if !found || narrower || cheaper {
			holding, found = held, true
		}
	}
	return holding, found
}

// Found is read off the interface: a point-to-point default route has an
// unspecified next hop.
func (g Gateway) Found() bool { return g.LUID != 0 }

// UplinkMTU is the size of the interface [towards]'s family leaves by with
// [exclude] left out, the other family's where that one has no way out.
func UplinkMTU(towards netip.Addr, exclude uint64) (int, error) {
	first, second := familyV4, familyV6
	if towards.Is6() {
		first, second = second, first
	}
	gateway, err := DefaultGateway(first, exclude)
	if err != nil {
		if gateway, err = DefaultGateway(second, exclude); err != nil {
			return 0, err
		}
	}
	return gateway.MTU()
}

// GatewayCandidate is one default route of one family as the tables read it.
type GatewayCandidate struct {
	Gateway

	Up bool

	// Internet is the system's own probe answering through the interface for
	// the route's family: a router without WAN still offers a default route.
	Internet bool
}

// WaysOut lists every default route the machine can leave by, ranked as
// [DefaultGateway] ranks one family, IPv4 before IPv6.
func WaysOut(exclude uint64) ([]Gateway, error) {
	v4, v6, errV4, errV6 := bothDefaultGateways(exclude)
	if errV4 != nil && errV6 != nil {
		return nil, errV4
	}
	return append(v4, v6...), nil
}

// RankGateways orders the default routes that are up, those reaching the internet first and by metric
// within each group. It skips [exclude], as a tunnel's own zero-metric default route would win.
// Where none reaches the internet the metric alone decides. Zero excludes nothing.
func RankGateways(candidates []GatewayCandidate, exclude uint64) []Gateway {
	kept := make([]GatewayCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		if !candidate.Up || (exclude != 0 && candidate.LUID == exclude) {
			continue
		}
		kept = append(kept, candidate)
	}
	slices.SortStableFunc(kept, func(left, right GatewayCandidate) int {
		if left.Internet != right.Internet {
			if left.Internet {
				return -1
			}
			return 1
		}
		return cmp.Compare(left.Metric, right.Metric)
	})
	ranked := make([]Gateway, 0, len(kept))
	for _, candidate := range kept {
		ranked = append(ranked, candidate.Gateway)
	}
	return ranked
}

// Connected is [Physical.Connected] and [Physical.LinkLocal] alone: the adapters
// that are up as if the tunnel [exclude] were not there, loopback aside, read
// whether or not a default route exists.
func Connected(exclude uint64) (Physical, error) {
	subnets, linkLocal, err := readAdapters(exclude)
	return Physical{Connected: subnets, LinkLocal: linkLocal}, err
}

// adaptersOf is what the adapters [up] stand on and those of them with an IPv6
// link-local address, [exclude] aside, sorted so two readings of one machine
// compare equal. Zero excludes nothing.
func adaptersOf(
	addresses map[uint64][]netip.Prefix, exclude uint64, up func(uint64) (LinkAdapter, bool),
) (subnets []Subnet, linkLocal []LinkAdapter) {
	for luid, held := range addresses {
		adapter, isUp := up(luid)
		if (exclude != 0 && luid == exclude) || !isUp {
			continue
		}
		for _, prefix := range localnet.Subnets(held) {
			subnets = append(subnets, Subnet{Prefix: prefix, LUID: luid, Index: adapter.Index})
		}
		if slices.ContainsFunc(held, func(prefix netip.Prefix) bool {
			return prefix.Addr().Is6() && prefix.Addr().IsLinkLocalUnicast()
		}) {
			linkLocal = append(linkLocal, adapter)
		}
	}
	slices.SortFunc(subnets, func(left, right Subnet) int {
		return cmp.Or(comparePrefixes(left.Prefix, right.Prefix), cmp.Compare(left.LUID, right.LUID))
	})
	slices.SortFunc(linkLocal, func(left, right LinkAdapter) int { return cmp.Compare(left.LUID, right.LUID) })
	return subnets, linkLocal
}

func subnetPrefixes(subnets []Subnet) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(subnets))
	for _, subnet := range subnets {
		prefixes = append(prefixes, subnet.Prefix)
	}
	return localnet.Subnets(prefixes)
}
