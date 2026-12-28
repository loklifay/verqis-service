package route

import (
	"errors"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	familyV4 = netlink.FAMILY_V4
	familyV6 = netlink.FAMILY_V6
)

// DefaultGateway answers which way out [family] takes in the main table,
// ignoring the interface [exclude]. The route metric is all there is to compare.
func DefaultGateway(family int, exclude uint64) (Gateway, error) {
	ranked, err := defaultGateways(family, exclude)
	if err != nil {
		return Gateway{}, err
	}
	if len(ranked) == 0 {
		return Gateway{}, ErrNoGateway
	}
	return ranked[0], nil
}

func bothDefaultGateways(exclude uint64) (v4, v6 []Gateway, errV4, errV6 error) {
	v4, errV4 = defaultGateways(familyV4, exclude)
	v6, errV6 = defaultGateways(familyV6, exclude)
	return v4, v6, errV4, errV6
}

func defaultGateways(family int, exclude uint64) ([]Gateway, error) {
	routes, err := mainRoutes(family)
	// A kernel without IPv6 has no way out in it, which is an answer.
	if family == familyV6 && errors.Is(err, unix.EAFNOSUPPORT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	candidates := make([]GatewayCandidate, 0, 2)
	for _, entry := range routes {
		if destination := prefixOf(entry.Dst, family); !destination.IsValid() || destination.Bits() != 0 {
			continue
		}
		index, nextHop := entry.LinkIndex, entry.Gw
		if index == 0 && len(entry.MultiPath) > 0 {
			index, nextHop = entry.MultiPath[0].LinkIndex, entry.MultiPath[0].Gw
		}
		link, err := netlink.LinkByIndex(index)
		if err != nil {
			continue
		}
		gateway := Gateway{
			LUID:   uint64(index),
			Index:  uint32(index),
			Metric: uint32(entry.Priority),
		}
		if address, ok := addrOf(nextHop); ok {
			gateway.NextHop = address
		}
		candidates = append(candidates, GatewayCandidate{Gateway: gateway, Up: linkUp(link)})
	}
	return RankGateways(candidates, exclude), nil
}

// MTU is the size of the interface the gateway stands on.
func (g Gateway) MTU() (int, error) {
	link, err := netlink.LinkByIndex(int(g.Index))
	if err != nil {
		return 0, err
	}
	return link.Attrs().MTU, nil
}

// PhysicalGateways is the gateways of [PhysicalInterface] and the families
// that would not read, the other parts left empty.
func PhysicalGateways(exclude uint64) (Physical, error) {
	v4, errV4 := DefaultGateway(familyV4, exclude)
	v6, errV6 := DefaultGateway(familyV6, exclude)
	unread, err := physicalFamilies(errV4, errV6)
	if err != nil {
		return Physical{}, err
	}
	return Physical{V4: v4, V6: v6, Unread: unread}, nil
}

// PhysicalInterface answers the way out and its resolvers as if the tunnel
// [exclude] were not there. A part whose table would not read is marked in
// [Physical.Unread]. Only both families failing is an error.
func PhysicalInterface(exclude uint64) (Physical, error) {
	physical, err := PhysicalGateways(exclude)
	if err != nil {
		return Physical{}, err
	}
	// A link without servers of its own asks the machine's, under index zero.
	if resolvers, err := resolversByInterface(); err == nil {
		physical.Resolvers = resolvers[physical.Interface().LUID]
		if len(physical.Resolvers) == 0 {
			physical.Resolvers = resolvers[0]
		}
	} else {
		physical.Unread |= UnreadResolvers
	}
	if physical.Connected, physical.LinkLocal, err = readAdapters(exclude); err != nil {
		physical.Unread |= UnreadSubnets
	}
	return physical, nil
}

func readAdapters(exclude uint64) ([]Subnet, []LinkAdapter, error) {
	links, err := linkList()
	if err != nil {
		return nil, nil, err
	}
	addresses, err := Addresses()
	if err != nil {
		return nil, nil, err
	}
	up := map[uint64]LinkAdapter{}
	for _, link := range links {
		if attributes := link.Attrs(); linkUp(link) && attributes.Flags&net.FlagLoopback == 0 {
			index := uint64(attributes.Index)
			up[index] = LinkAdapter{LUID: index, Index: uint32(index), Name: attributes.Name}
		}
	}
	subnets, linkLocal := adaptersOf(addresses, exclude, func(index uint64) (LinkAdapter, bool) {
		adapter, isUp := up[index]
		return adapter, isUp
	})
	return subnets, linkLocal, nil
}

// linkUp counts a device that never reports carrier, a TUN or a PPP link, as up
// once it is administratively up.
func linkUp(link netlink.Link) bool {
	attributes := link.Attrs()
	switch attributes.OperState {
	case netlink.OperUp:
		return true
	case netlink.OperUnknown:
		return attributes.Flags&net.FlagUp != 0
	default:
		return false
	}
}
