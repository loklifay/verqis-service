package route

import (
	"cmp"
	"math"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Interfaces lists adapters that are up or carry an address, leaving out the NDIS
// filter layers (QoS, WFP) that stand over real adapters under their names.
func Interfaces() ([]Interface, error) {
	rows, err := interfaceRows()
	if err != nil {
		return nil, err
	}
	addresses, err := Addresses()
	if err != nil {
		return nil, err
	}
	resolvers, err := resolversByInterface()
	if err != nil {
		return nil, err
	}
	ipMTUs, err := ipMTUByInterface()
	if err != nil {
		return nil, err
	}

	found := make([]Interface, 0, len(rows))
	for _, row := range rows {
		luid := uint64(row.InterfaceLUID)
		owned := addresses[luid]
		if row.OperStatus != winipcfg.IfOperStatusUp && len(owned) == 0 {
			continue
		}
		if row.InterfaceAndOperStatusFlags&winipcfg.IAOSFFilterInterface != 0 {
			continue
		}
		found = append(found, Interface{
			Name:        row.Alias(),
			Description: row.Description(),
			Index:       row.InterfaceIndex,
			LUID:        luid,
			State:       operStatusName(row.OperStatus),
			MTU:         cmp.Or(ipMTUs[luid], row.MTU),
			Addresses:   owned,
			Resolvers:   resolvers[luid],
		})
	}
	sortInterfaces(found)
	return found, nil
}

// Routes lists the routing table without the multicast and broadcast rows every
// interface carries.
func Routes() ([]Route, error) {
	names, err := interfaceNames()
	if err != nil {
		return nil, err
	}
	return routesNamed(names)
}

// routesNamed is [Routes] with the interface names already read.
func routesNamed(names map[uint64]string) ([]Route, error) {
	rows, err := winipcfg.GetIPForwardTable2(familyAny)
	if err != nil {
		return nil, err
	}

	found := make([]Route, 0, len(rows))
	for _, row := range rows {
		destination := row.DestinationPrefix.Prefix()
		if !destination.IsValid() || boilerplate(destination) {
			continue
		}
		found = append(found, Route{
			Destination: destination,
			NextHop:     row.NextHop.Addr().Unmap(),
			Interface:   names[uint64(row.InterfaceLUID)],
			Index:       row.InterfaceIndex,
			Metric:      row.Metric,
		})
	}
	sortRoutes(found)
	return found, nil
}

const familyAny = winipcfg.AddressFamily(windows.AF_UNSPEC)

// interfaceRows skips the statistics, the expensive half of the call.
func interfaceRows() ([]winipcfg.MibIfRow2, error) {
	return winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
}

// Addresses groups the unicast addresses by interface, in the table's order.
func Addresses() (map[uint64][]netip.Prefix, error) {
	rows, err := winipcfg.GetUnicastIPAddressTable(familyAny)
	if err != nil {
		return nil, err
	}
	owned := make(map[uint64][]netip.Prefix, len(rows))
	for _, row := range rows {
		address := row.Address.Addr().Unmap()
		if !address.IsValid() {
			continue
		}
		luid := uint64(row.InterfaceLUID)
		owned[luid] = append(owned[luid],
			netip.PrefixFrom(address, int(row.OnLinkPrefixLength)))
	}
	return owned, nil
}

// ipMTUByInterface is what packets are cut to: the interface row's own MTU is
// the link's, 65535 on every Wintun adapter whatever the tunnel set. IPv4 wins
// where both families have one.
func ipMTUByInterface() (map[uint64]uint32, error) {
	rows, err := winipcfg.GetIPInterfaceTable(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	mtus := make(map[uint64]uint32, len(rows))
	for _, row := range rows {
		luid := uint64(row.InterfaceLUID)
		// Loopback answers «unlimited».
		if row.NLMTU == math.MaxUint32 {
			continue
		}
		if _, taken := mtus[luid]; taken && row.Family != windows.AF_INET {
			continue
		}
		mtus[luid] = row.NLMTU
	}
	return mtus, nil
}

type adapterResolvers struct {
	luid      uint64
	up        bool
	resolvers []netip.Addr
}

// readResolvers reads every adapter's resolvers in one pass, as LUID.DNS walks the whole adapter list per call.
func readResolvers() ([]adapterResolvers, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(familyAny, winipcfg.GAAFlagDefault)
	if err != nil {
		return nil, err
	}
	found := make([]adapterResolvers, 0, len(adapters))
	for _, adapter := range adapters {
		entry := adapterResolvers{
			luid: uint64(adapter.LUID),
			up:   adapter.OperStatus == winipcfg.IfOperStatusUp,
		}
		for server := adapter.FirstDNSServerAddress; server != nil; server = server.Next {
			if address, ok := netip.AddrFromSlice(server.Address.IP()); ok {
				entry.resolvers = append(entry.resolvers, address.Unmap())
			}
		}
		found = append(found, entry)
	}
	return found, nil
}

func resolversByInterface() (map[uint64][]netip.Addr, error) {
	adapters, err := readResolvers()
	if err != nil {
		return nil, err
	}
	resolvers := make(map[uint64][]netip.Addr, len(adapters))
	for _, adapter := range adapters {
		if len(adapter.resolvers) > 0 {
			resolvers[adapter.luid] = adapter.resolvers
		}
	}
	return resolvers, nil
}

// SystemResolvers are what Windows asks with the tunnel [exclude] left out: the
// resolvers of every interface that is up, each once, since a name may go to
// any of them.
func SystemResolvers(exclude uint64) ([]netip.Addr, error) {
	adapters, err := readResolvers()
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Addr]bool, 4)
	resolvers := make([]netip.Addr, 0, 4)
	for _, adapter := range adapters {
		if adapter.luid == exclude || !adapter.up {
			continue
		}
		for _, address := range adapter.resolvers {
			if seen[address] || !answersNames(address) {
				continue
			}
			seen[address] = true
			resolvers = append(resolvers, address)
		}
	}
	return resolvers, nil
}

func interfaceNames() (map[uint64]string, error) {
	rows, err := interfaceRows()
	if err != nil {
		return nil, err
	}
	names := make(map[uint64]string, len(rows))
	for _, row := range rows {
		names[uint64(row.InterfaceLUID)] = row.Alias()
	}
	return names, nil
}

func operStatusName(status winipcfg.IfOperStatus) string {
	switch status {
	case winipcfg.IfOperStatusUp:
		return interfaceUp
	case winipcfg.IfOperStatusDown:
		return "down"
	case winipcfg.IfOperStatusTesting:
		return "testing"
	case winipcfg.IfOperStatusDormant:
		return "dormant"
	case winipcfg.IfOperStatusNotPresent:
		return "absent"
	case winipcfg.IfOperStatusLowerLayerDown:
		return "lower layer down"
	default:
		return "unknown"
	}
}
