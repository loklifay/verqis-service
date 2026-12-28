package killswitch

import (
	"fmt"
	"net/netip"
	"slices"

	"verqis-service/internal/flowcond"
)

// Within one sublayer the highest matching weight decides: the block sits below
// every permit.
const (
	weightBlockEverything  = 0
	weightPermitTunnel     = 12
	weightPermitContainers = 12
	weightPermitNetwork    = 12
	weightPermitDHCP       = 12
	weightPermitNDP        = 12
	weightPermitPort       = 12
	weightPermitLoopback   = 13
	weightPermitResolver   = 14
	weightPermitOwnService = 15
)

// DHCP ports. Without them a lease cannot be renewed and the network goes hours later.
const (
	dhcpServerPort = 67
	dhcpClientPort = 68

	dhcpV6ServerPort = 547
	dhcpV6ClientPort = 546
)

// The neighbour discovery messages IPv6 cannot do without: blocking them breaks addressing.
const (
	icmpRouterSolicitation    = 133
	icmpRouterAdvertisement   = 134
	icmpNeighborSolicitation  = 135
	icmpNeighborAdvertisement = 136
	icmpRedirect              = 137
)

// fe80::/10 is the link, ff02::2 every router on it, and the two groups are where
// DHCPv6 servers listen.
var (
	linkLocalV6     = netip.MustParsePrefix("fe80::/10")
	allRoutersV6    = netip.MustParseAddr("ff02::2")
	dhcpV6LinkLocal = netip.MustParseAddr("ff02::1:2")
	dhcpV6SiteLocal = netip.MustParseAddr("ff05::1:3")
)

// blockMatch is what a filter looks at beyond the layer it sits on.
type blockMatch int

const (
	// matchEverything is the block the permits are weighed against.
	matchEverything blockMatch = iota

	// The tunnel child is the same file, so one application ID also permits the handshake.
	matchOwnService

	// Traffic that never leaves the machine.
	matchLocalTraffic

	// The tunnel adapter by LUID.
	matchTunnel

	// One prefix of the local network.
	matchNetwork

	// The DHCP client conversation.
	matchDHCP

	// One resolver the person listed as an exception.
	matchResolver

	// One kind of neighbour discovery message.
	matchNDP

	// DHCPv6 goes to a multicast group and is answered from the link.
	matchDHCPv6

	// The programs an including list sends through the tunnel.
	matchChosen

	// TCP ports on this machine the client opened to the local network.
	matchLocalPorts

	// UDP to the discovery groups on the tunnel adapter.
	matchDiscovery

	// A compartment other than the host's: a process isolated container connects there.
	matchContainers

	// A DHCP server on this machine, as Internet Connection Sharing runs it.
	matchDHCPServer

	// The prefixes of the flows a rule holds to a protocol and remote ports.
	matchHeldNetwork
)

// blockFilter is one filter without WFP types, so the plan can be tested without a
// machine.
type blockFilter struct {
	Name     string
	Family   dnsFamily
	Inbound  bool
	Permit   bool
	Weight   uint8
	Match    blockMatch
	Resolver netip.Addr
	Tunnel   uint64

	// Networks is a list because conditions on one field are ORed: a country is one
	// filter.
	Networks []netip.Prefix

	// The ICMPv6 message this filter is about, for [matchNDP].
	ICMPType uint16

	// Applications are the paths [matchChosen] names, ORed like Networks.
	Applications []string

	// Blocked holds a filter of the app block to these programs on top of what
	// [Match] names, ORed like Networks.
	Blocked []string

	// Ports are what [matchLocalPorts] names, ORed like Networks.
	Ports []uint16

	// When is the protocol and remote ports [matchHeldNetwork] narrows its networks to.
	When flowcond.Condition
}

// planFilters picks the set: the machine, or only the programs an including list
// chose.
func planFilters(plan Plan, localNetworks []netip.Prefix, resolvers []netip.Addr) []blockFilter {
	var filters []blockFilter
	if len(plan.Chosen) > 0 {
		filters = planChosen(plan.Chosen, plan.TunnelLUID, localNetworks, resolvers)
	} else {
		filters = planBlocking(plan.TunnelLUID, localNetworks, resolvers)
	}
	if plan.TunnelLUID == 0 || plan.JoiningLUID == 0 {
		return filters
	}
	for _, family := range []dnsFamily{familyV4, familyV6} {
		for _, inbound := range []bool{false, true} {
			filters = append(filters, tunnelPermit(family, inbound, plan.JoiningLUID))
		}
	}
	return filters
}

// tunnelPermit lets [family] through the adapter [luid] in one direction.
func tunnelPermit(family dnsFamily, inbound bool, luid uint64) blockFilter {
	return blockFilter{
		Name:    fmt.Sprintf("Verqis: permit the tunnel adapter (%s, %s)", family, wayOf(inbound)),
		Family:  family,
		Inbound: inbound,
		Permit:  true,
		Weight:  weightPermitTunnel,
		Match:   matchTunnel,
		Tunnel:  luid,
	}
}

// planChosen blocks the chosen programs everywhere but the tunnel and leaves every other
// program alone. The permits are the machine-wide ones a chosen program still needs.
func planChosen(
	chosen []string, tunnelLUID uint64, localNetworks []netip.Prefix, resolvers []netip.Addr,
) []blockFilter {
	filters := make([]blockFilter, 0, 16)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		networks := ofFamily(localNetworks, family)
		for _, inbound := range []bool{false, true} {
			filters = append(filters,
				blockFilter{
					Name: fmt.Sprintf("Verqis: block the chosen programs outside the tunnel (%s, %s)",
						family, wayOf(inbound)),
					Family:       family,
					Inbound:      inbound,
					Weight:       weightBlockEverything,
					Match:        matchChosen,
					Applications: slices.Clone(chosen),
				},
			)
			filters = append(filters, localPermits(family, inbound, tunnelLUID, networks)...)
		}
		filters = append(filters, resolverPermits(resolvers, family)...)
	}
	return filters
}

// reachOf reads whom [filters] standing block from their blocks, against the
// number of blocks one whole set of each kind has.
func reachOf(filters, unconditional, conditional int) Reach {
	whole := count(planBlocking(0, nil, nil), matchEverything)
	switch {
	case filters == 0:
		return ""
	case unconditional == whole && conditional == 0:
		return ReachMachine
	case unconditional == 0 && conditional == count(planChosen([]string{""}, 0, nil, nil), matchChosen):
		return ReachChosen
	default:
		return ReachPartial
	}
}

func count(filters []blockFilter, match blockMatch) int {
	total := 0
	for _, filter := range filters {
		if filter.Match == match {
			total++
		}
	}
	return total
}

// planBlocking blocks everything, then names what still passes. It reproduces the set of
// amneziawg-windows: that library's sublayer GUID is made at runtime and a block in one
// sublayer beats a permit in another. A zero tunnel LUID permits no tunnel.
func planBlocking(tunnelLUID uint64, localNetworks []netip.Prefix, resolvers []netip.Addr) []blockFilter {
	filters := make([]blockFilter, 0, 32)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		networks := ofFamily(localNetworks, family)
		for _, inbound := range []bool{false, true} {
			filters = append(filters,
				blockFilter{
					Name:    fmt.Sprintf("Verqis: block everything outside the tunnel (%s, %s)", family, wayOf(inbound)),
					Family:  family,
					Inbound: inbound,
					Weight:  weightBlockEverything,
					Match:   matchEverything,
				},
				blockFilter{
					Name:    fmt.Sprintf("Verqis: permit the service itself (%s, %s)", family, wayOf(inbound)),
					Family:  family,
					Inbound: inbound,
					Permit:  true,
					Weight:  weightPermitOwnService,
					Match:   matchOwnService,
				},
			)
			filters = append(filters, localPermits(family, inbound, tunnelLUID, networks)...)

			if family == familyV4 {
				filters = append(filters, blockFilter{
					Name:    fmt.Sprintf("Verqis: permit DHCP (%s)", wayOf(inbound)),
					Family:  family,
					Inbound: inbound,
					Permit:  true,
					Weight:  weightPermitDHCP,
					Match:   matchDHCP,
				}, dhcpServerPermit(inbound))
			} else {
				filters = append(filters, blockFilter{
					Name:    fmt.Sprintf("Verqis: permit DHCPv6 (%s)", wayOf(inbound)),
					Family:  family,
					Inbound: inbound,
					Permit:  true,
					Weight:  weightPermitDHCP,
					Match:   matchDHCPv6,
				})
				filters = append(filters, ndpFilters(inbound)...)
			}
		}

		filters = append(filters, resolverPermits(resolvers, family)...)
	}
	return filters
}

// dhcpServerPermit lets a virtual machine or a hotspot client lease its address
// from this machine: the client side of DHCP swaps the ports and does not match.
func dhcpServerPermit(inbound bool) blockFilter {
	return blockFilter{
		Name:    fmt.Sprintf("Verqis: permit the DHCP server on this machine (%s)", wayOf(inbound)),
		Family:  familyV4,
		Inbound: inbound,
		Permit:  true,
		Weight:  weightPermitDHCP,
		Match:   matchDHCPServer,
	}
}

// localPermits are what both plans let past their block in one family and direction:
// loopback, the tunnel unless its LUID is zero, and [networks]. Containers connect
// out only beside a tunnel, a published port stays as closed as the host's.
func localPermits(family dnsFamily, inbound bool, tunnelLUID uint64, networks []netip.Prefix) []blockFilter {
	filters := []blockFilter{{
		Name:    fmt.Sprintf("Verqis: permit loopback (%s, %s)", family, wayOf(inbound)),
		Family:  family,
		Inbound: inbound,
		Permit:  true,
		Weight:  weightPermitLoopback,
		Match:   matchLocalTraffic,
	}}
	if tunnelLUID != 0 {
		filters = append(filters, tunnelPermit(family, inbound, tunnelLUID))
	}
	if tunnelLUID != 0 && !inbound {
		filters = append(filters, blockFilter{
			Name:   fmt.Sprintf("Verqis: permit containers (%s, outbound)", family),
			Family: family,
			Permit: true,
			Weight: weightPermitContainers,
			Match:  matchContainers,
		})
	}
	if len(networks) > 0 {
		filters = append(filters, blockFilter{
			Name:     permittedNetworksName(networks, inbound),
			Family:   family,
			Inbound:  inbound,
			Permit:   true,
			Weight:   weightPermitNetwork,
			Match:    matchNetwork,
			Networks: networks,
		})
	}
	return filters
}

// resolverPermits are outbound only: a resolver exception must not open the
// machine to the resolver.
func resolverPermits(resolvers []netip.Addr, family dnsFamily) []blockFilter {
	var filters []blockFilter
	for _, resolver := range resolvers {
		if familyOf(resolver) != family {
			continue
		}
		filters = append(filters, blockFilter{
			Name:     fmt.Sprintf("Verqis: permit the resolver %s", resolver),
			Family:   family,
			Permit:   true,
			Weight:   weightPermitResolver,
			Match:    matchResolver,
			Resolver: resolver,
		})
	}
	return filters
}

// ndpFilters mirrors permitNdp of amneziawg-windows for one direction:
// solicitations go out, advertisements come in, the neighbour pair travels both
// ways.
func ndpFilters(inbound bool) []blockFilter {
	type message struct {
		kind    uint16
		inbound bool
		both    bool
		remote  netip.Prefix
	}

	messages := []message{
		{kind: icmpRouterSolicitation, remote: netip.PrefixFrom(allRoutersV6, allRoutersV6.BitLen())},
		{kind: icmpRouterAdvertisement, inbound: true, remote: linkLocalV6},
		{kind: icmpNeighborSolicitation, both: true},
		{kind: icmpNeighborAdvertisement, both: true},
		{kind: icmpRedirect, inbound: true, remote: linkLocalV6},
	}

	filters := make([]blockFilter, 0, len(messages))
	for _, wanted := range messages {
		if !wanted.both && wanted.inbound != inbound {
			continue
		}
		filters = append(filters, blockFilter{
			Name: fmt.Sprintf("Verqis: permit ICMPv6 %d (%s)",
				wanted.kind, wayOf(inbound)),
			Family:   familyV6,
			Inbound:  inbound,
			Permit:   true,
			Weight:   weightPermitNDP,
			Match:    matchNDP,
			ICMPType: wanted.kind,
			Networks: validPrefixes(wanted.remote),
		})
	}
	return filters
}

// sameFilter compares field by field, since Networks makes the struct uncomparable.
func sameFilter(a, b blockFilter) bool {
	return a.Name == b.Name &&
		a.Family == b.Family &&
		a.Inbound == b.Inbound &&
		a.Permit == b.Permit &&
		a.Weight == b.Weight &&
		a.Match == b.Match &&
		a.Resolver == b.Resolver &&
		a.Tunnel == b.Tunnel &&
		a.ICMPType == b.ICMPType &&
		slices.Equal(a.Networks, b.Networks) &&
		slices.Equal(a.Applications, b.Applications) &&
		slices.Equal(a.Blocked, b.Blocked) &&
		slices.Equal(a.Ports, b.Ports) &&
		a.When == b.When
}

func ofFamily(prefixes []netip.Prefix, family dnsFamily) []netip.Prefix {
	matching := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if familyOf(prefix.Addr()) == family {
			matching = append(matching, prefix)
		}
	}
	return matching
}

func validPrefixes(prefixes ...netip.Prefix) []netip.Prefix {
	valid := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix.IsValid() {
			valid = append(valid, prefix)
		}
	}
	return valid
}

// permittedNetworksName names a single prefix and counts larger sets.
func permittedNetworksName(networks []netip.Prefix, inbound bool) string {
	if len(networks) == 1 {
		return fmt.Sprintf("Verqis: permit the local network %s (%s)",
			networks[0], wayOf(inbound))
	}
	return fmt.Sprintf("Verqis: permit %d networks past the tunnel (%s)",
		len(networks), wayOf(inbound))
}

func wayOf(inbound bool) string {
	if inbound {
		return "inbound"
	}
	return "outbound"
}
