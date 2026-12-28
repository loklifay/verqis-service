package route

import (
	"cmp"
	"net/netip"
	"slices"
)

type Interface struct {
	Name        string
	Description string
	Index       uint32
	LUID        uint64
	State       string
	MTU         uint32
	Addresses   []netip.Prefix
	Resolvers   []netip.Addr
}

type Route struct {
	Destination netip.Prefix
	NextHop     netip.Addr
	Interface   string
	Index       uint32
	Metric      uint32
}

// siteLocal holds fec0:0:0:ffff::1–3, which Windows hands every interface that
// has no resolver of its own. The range is deprecated and nothing answers there.
var siteLocal = netip.MustParsePrefix("fec0::/10")

func answersNames(resolver netip.Addr) bool { return !siteLocal.Contains(resolver) }

var broadcastV4 = netip.MustParseAddr("255.255.255.255")

func boilerplate(destination netip.Prefix) bool {
	address := destination.Addr()
	return address.IsMulticast() || address == broadcastV4
}

// Sorted so two snapshots of one machine differ only where the machine did.
func sortInterfaces(found []Interface) {
	for _, entry := range found {
		slices.SortFunc(entry.Addresses, comparePrefixes)
		slices.SortFunc(entry.Resolvers, compareAddresses)
	}
	slices.SortFunc(found, func(left, right Interface) int {
		return cmp.Or(
			cmp.Compare(left.Name, right.Name),
			cmp.Compare(left.Index, right.Index),
		)
	})
}

func sortRoutes(found []Route) {
	slices.SortFunc(found, func(left, right Route) int {
		return cmp.Or(
			comparePrefixes(left.Destination, right.Destination),
			cmp.Compare(left.Metric, right.Metric),
			cmp.Compare(left.Interface, right.Interface),
			cmp.Compare(left.Index, right.Index),
		)
	})
}

// comparePrefixes keeps the families apart, IPv4 first.
func comparePrefixes(left, right netip.Prefix) int {
	return cmp.Or(
		compareAddresses(left.Addr(), right.Addr()),
		cmp.Compare(left.Bits(), right.Bits()),
	)
}

func compareAddresses(left, right netip.Addr) int {
	return cmp.Or(
		cmp.Compare(left.BitLen(), right.BitLen()),
		left.Compare(right),
	)
}
