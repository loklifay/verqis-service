package route

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/netstate"
)

// DefaultGateway answers which way out [family] takes now, ignoring [exclude],
// ranked by [RankGateways] as the tunnel's own socket is bound.
func DefaultGateway(family winipcfg.AddressFamily, exclude uint64) (Gateway, error) {
	return readTables(family).gateway(family, exclude)
}

// bothDefaultGateways ranks each family's default routes off one reading of
// the interfaces.
func bothDefaultGateways(exclude uint64) (v4, v6 []Gateway, errV4, errV6 error) {
	read := readTables(familyV4, familyV6)
	v4, errV4 = read.gateways(familyV4, exclude)
	v6, errV6 = read.gateways(familyV6, exclude)
	return v4, v6, errV4, errV6
}

// MTU is what the gateway's interface carries in the gateway's family.
func (g Gateway) MTU() (int, error) {
	luid, family := winipcfg.LUID(g.LUID), familyV4
	if g.NextHop.Is6() {
		family = familyV6
	}
	link, err := luid.Interface()
	if err != nil {
		return 0, err
	}
	network, err := luid.IPInterface(family)
	if err != nil {
		return 0, err
	}
	return int(CarriedMTU(link.MTU, network.NLMTU)), nil
}

// CarriedMTU is what an interface carries for one family: Windows keeps the network
// layer's MTU per family apart from the link's, and either may be the smaller.
func CarriedMTU(linkMTU, networkMTU uint32) uint32 {
	if networkMTU == 0 || linkMTU != 0 && linkMTU < networkMTU {
		return linkMTU
	}
	return networkMTU
}

// tables is one reading of the interfaces and of the routes of [families], so
// every part of an answer describes the same moment.
type tables struct {
	interfaces    map[uint64]*winipcfg.MibIfRow2
	interfacesErr error
	families      map[winipcfg.AddressFamily]familyTables
	internet      map[uint64]netstate.Reach
}

type familyTables struct {
	routes  []winipcfg.MibIPforwardRow2
	metrics map[winipcfg.LUID]uint32
	err     error
}

func readTables(families ...winipcfg.AddressFamily) tables {
	read := tables{families: make(map[winipcfg.AddressFamily]familyTables, len(families))}
	rows, err := interfaceRows()
	read.interfaces, read.interfacesErr = make(map[uint64]*winipcfg.MibIfRow2, len(rows)), err
	for index := range rows {
		read.interfaces[uint64(rows[index].InterfaceLUID)] = &rows[index]
	}
	for _, family := range families {
		var each familyTables
		if each.routes, each.err = winipcfg.GetIPForwardTable2(family); each.err == nil {
			each.metrics, each.err = interfaceMetrics(family)
		}
		// No route or no stack in the family is a family without a way out.
		if errors.Is(each.err, windows.ERROR_NOT_FOUND) || errors.Is(each.err, windows.ERROR_NOT_SUPPORTED) {
			each = familyTables{}
		}
		read.families[family] = each
	}
	if len(families) > 0 {
		read.internet = netstate.Internet()
	}
	return read
}

func (t tables) gateway(family winipcfg.AddressFamily, exclude uint64) (Gateway, error) {
	ranked, err := t.gateways(family, exclude)
	if err != nil {
		return Gateway{}, err
	}
	if len(ranked) == 0 {
		return Gateway{}, ErrNoGateway
	}
	return ranked[0], nil
}

func (t tables) gateways(family winipcfg.AddressFamily, exclude uint64) ([]Gateway, error) {
	read := t.families[family]
	if read.err != nil {
		return nil, read.err
	}
	if t.interfacesErr != nil {
		return nil, t.interfacesErr
	}
	candidates := make([]GatewayCandidate, 0, len(read.routes))
	for index := range read.routes {
		row := &read.routes[index]
		if row.DestinationPrefix.Prefix().Bits() != 0 {
			continue
		}
		adapter, found := t.interfaces[uint64(row.InterfaceLUID)]
		if !found {
			continue
		}
		metric, found := read.metrics[row.InterfaceLUID]
		if !found {
			continue
		}
		candidates = append(candidates, GatewayCandidate{
			Gateway: Gateway{
				LUID:    uint64(row.InterfaceLUID),
				Index:   row.InterfaceIndex,
				NextHop: row.NextHop.Addr().Unmap(),
				Metric:  row.Metric + metric,
			},
			Up:       adapter.OperStatus == winipcfg.IfOperStatusUp,
			Internet: t.internet[uint64(row.InterfaceLUID)].Of(uint16(family)),
		})
	}
	return RankGateways(candidates, exclude), nil
}

// up answers an adapter that carries traffic: up, and not loopback.
func (t tables) up(luid uint64) (LinkAdapter, bool) {
	row, found := t.interfaces[luid]
	if !found || row.OperStatus != winipcfg.IfOperStatusUp || row.Type == winipcfg.IfTypeSoftwareLoopback {
		return LinkAdapter{}, false
	}
	return LinkAdapter{LUID: luid, Index: row.InterfaceIndex, Name: row.Alias()}, true
}

func interfaceMetrics(family winipcfg.AddressFamily) (map[winipcfg.LUID]uint32, error) {
	rows, err := winipcfg.GetIPInterfaceTable(family)
	if err != nil {
		return nil, err
	}
	metrics := make(map[winipcfg.LUID]uint32, len(rows))
	for index := range rows {
		metrics[rows[index].InterfaceLUID] = rows[index].Metric
	}
	return metrics, nil
}

// PhysicalGateways is the gateways of [PhysicalInterface] and the families
// that would not read, the other parts left empty.
func PhysicalGateways(exclude uint64) (Physical, error) {
	return readTables(familyV4, familyV6).physicalGateways(exclude)
}

func (t tables) physicalGateways(exclude uint64) (Physical, error) {
	v4, errV4 := t.gateway(familyV4, exclude)
	v6, errV6 := t.gateway(familyV6, exclude)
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
	read := readTables(familyV4, familyV6)
	physical, err := read.physicalGateways(exclude)
	if err != nil {
		return Physical{}, err
	}
	physical.Routes = read.foreignRoutes(exclude)
	if resolvers, err := resolversByInterface(); err == nil {
		physical.Resolvers = resolvers[physical.Interface().LUID]
	} else {
		physical.Unread |= UnreadResolvers
	}
	if physical.Connected, physical.LinkLocal, err = read.adapters(exclude); err != nil {
		physical.Unread |= UnreadSubnets
	}
	return physical, nil
}

func readAdapters(exclude uint64) ([]Subnet, []LinkAdapter, error) {
	return readTables().adapters(exclude)
}

func (t tables) adapters(exclude uint64) ([]Subnet, []LinkAdapter, error) {
	if t.interfacesErr != nil {
		return nil, nil, t.interfacesErr
	}
	addresses, err := Addresses()
	if err != nil {
		return nil, nil, err
	}
	subnets, linkLocal := adaptersOf(addresses, exclude, t.up)
	return subnets, linkLocal, nil
}

// foreignRoutes reads what the adapters that are up hold narrower than a default route,
// another VPN's included, as with no tunnel a range it holds would go there.
// Unreadable tables read as none.
func (t tables) foreignRoutes(exclude uint64) []ForeignRoute {
	if t.interfacesErr != nil {
		return nil
	}
	var candidates []ForeignRoute
	for _, family := range []winipcfg.AddressFamily{familyV4, familyV6} {
		read := t.families[family]
		if read.err != nil {
			continue
		}
		for index := range read.routes {
			row := &read.routes[index]
			metric, found := read.metrics[row.InterfaceLUID]
			if !found {
				continue
			}
			candidates = append(candidates, ForeignRoute{
				Prefix: row.DestinationPrefix.Prefix().Masked(),
				Way:    Way{LUID: uint64(row.InterfaceLUID), NextHop: row.NextHop.Addr().Unmap()},
				Index:  row.InterfaceIndex,
				Metric: row.Metric + metric,
			})
		}
	}
	up := func(luid uint64) bool {
		_, isUp := t.up(luid)
		return isUp
	}
	return keepForeign(candidates, exclude, up, laidHere)
}

// keepForeign leaves out the default routes, the tunnel's routes, this service's own, and what
// every adapter has: loopback, IPv6 link-local, multicast and broadcast. IPv4 link-local stays:
// only an adapter on an APIPA address holds it, and a bypass by the default gateway would take that link away.
func keepForeign(
	candidates []ForeignRoute, tunnel uint64, up func(uint64) bool, ours func(entry) bool,
) []ForeignRoute {
	kept := make([]ForeignRoute, 0, len(candidates))
	for _, candidate := range candidates {
		address := candidate.Prefix.Addr()
		if candidate.Prefix.Bits() == 0 || candidate.LUID == tunnel || !up(candidate.LUID) ||
			address.IsLoopback() || (address.Is6() && address.IsLinkLocalUnicast()) || address.IsMulticast() ||
			candidate.Prefix == limitedBroadcast {
			continue
		}
		if ours(entry{
			destination: candidate.Prefix,
			luid:        winipcfg.LUID(candidate.LUID),
			nextHop:     candidate.NextHop,
		}) {
			continue
		}
		kept = append(kept, candidate)
	}
	slices.SortFunc(kept, func(left, right ForeignRoute) int {
		return cmp.Or(left.Prefix.Addr().Compare(right.Prefix.Addr()),
			cmp.Compare(left.Prefix.Bits(), right.Prefix.Bits()),
			cmp.Compare(left.LUID, right.LUID),
			left.NextHop.Compare(right.NextHop))
	})
	return kept
}

var limitedBroadcast = netip.MustParsePrefix("255.255.255.255/32")
