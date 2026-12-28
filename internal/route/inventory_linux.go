package route

import (
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
)

// Interfaces lists the interfaces that are up or carry an address.
func Interfaces() ([]Interface, error) {
	links, err := linkList()
	if err != nil {
		return nil, err
	}
	// Unreadable addresses and resolvers leave their columns empty, not the table.
	addresses, _ := Addresses()
	resolvers, _ := resolversByInterface()
	found := make([]Interface, 0, len(links))
	for _, link := range links {
		attributes := link.Attrs()
		owned := addresses[uint64(attributes.Index)]
		if !linkUp(link) && len(owned) == 0 {
			continue
		}
		found = append(found, Interface{
			Name:        attributes.Name,
			Description: link.Type(),
			Index:       uint32(attributes.Index),
			LUID:        uint64(attributes.Index),
			State:       stateOf(link),
			MTU:         uint32(attributes.MTU),
			Addresses:   owned,
			Resolvers:   resolvers[uint64(attributes.Index)],
		})
	}
	sortInterfaces(found)
	return found, nil
}

// Routes lists the main table, where every way out but the tunnel's lives.
func Routes() ([]Route, error) {
	names := map[int]string{}
	if links, err := linkList(); err == nil {
		for _, link := range links {
			names[link.Attrs().Index] = link.Attrs().Name
		}
	}
	found := []Route{}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rows, err := mainRoutes(family)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			destination := prefixOf(row.Dst, family)
			if !destination.IsValid() || boilerplate(destination) {
				continue
			}
			entry := Route{
				Destination: destination,
				Interface:   names[row.LinkIndex],
				Index:       uint32(row.LinkIndex),
				Metric:      uint32(row.Priority),
			}
			if address, ok := addrOf(row.Gw); ok {
				entry.NextHop = address
			}
			found = append(found, entry)
		}
	}
	sortRoutes(found)
	return found, nil
}

// Addresses groups the addresses by interface index, in the kernel's order.
func Addresses() (map[uint64][]netip.Prefix, error) {
	rows, err := addrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	owned := make(map[uint64][]netip.Prefix, len(rows))
	for _, row := range rows {
		if prefix := prefixOf(row.IPNet, familyOfIP(row.IP)); prefix.IsValid() {
			index := uint64(row.LinkIndex)
			owned[index] = append(owned[index], prefix)
		}
	}
	return owned, nil
}

func stateOf(link netlink.Link) string {
	if linkUp(link) {
		return interfaceUp
	}
	switch link.Attrs().OperState {
	case netlink.OperDown:
		return "down"
	case netlink.OperDormant:
		return "dormant"
	case netlink.OperNotPresent:
		return "absent"
	case netlink.OperLowerLayerDown:
		return "lower layer down"
	case netlink.OperTesting:
		return "testing"
	default:
		return "unknown"
	}
}

func addrOf(ip net.IP) (netip.Addr, bool) {
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return address.Unmap(), true
}

func familyOfIP(ip net.IP) int {
	if ip.To4() != nil {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}
