package netid

import (
	"net/netip"
	"slices"

	"verqis-service/internal/logging"
	"verqis-service/internal/route"
)

// Current is the network under the machine, or the zero value when no adapter
// carries a default route. exclude is a raised tunnel's interface, whose route
// says nothing about the place underneath.
func Current(exclude uint64) Network {
	network, carrier := standing(exclude, ssidOn)
	if network.Gateway != "" {
		network.GatewayMAC = gatewayMAC(carrier.LUID, carrier.NextHop.Unmap().WithZone(""))
	}
	return network
}

// Present is whether [Current] knows a network, without asking the router, which may be silent for seconds.
func Present(exclude uint64) bool {
	network, _ := standing(exclude, func(uint64) string { return "" })
	return network.Known()
}

func standing(exclude uint64, ssidOf func(luid uint64) string) (Network, Carrier) {
	carriers, err := Carriers(exclude)
	if err != nil {
		return Network{}, Carrier{}
	}
	addresses, err := route.Addresses()
	if err != nil {
		return Network{}, Carrier{}
	}
	for _, carrier := range carriers {
		owned := sortedAddresses(addresses[carrier.LUID])
		ssid := func() string { return ssidOf(carrier.LUID) }
		link := Link{Transport: carrier.Transport, PointToPoint: carrier.PointToPoint}
		if network := identified(link, owned, carrier.NextHop, ssid); network.Known() {
			return network, carrier
		}
	}
	return Network{}, Carrier{}
}

// Carrier is a way out that stands on a network of its own.
type Carrier struct {
	route.Gateway
	Transport    Transport
	PointToPoint bool
}

// Carriers are the interfaces the machine leaves by, [exclude] aside, best first
// and each once. Loopback, virtual adapters and another VPN are no network.
// A VPN is told by routing most of the public space, as its adapter may call itself Ethernet.
func Carriers(exclude uint64) ([]Carrier, error) {
	waysOut, err := route.WaysOut(exclude)
	if err != nil {
		return nil, err
	}
	captures, err := route.ReadCaptures(func(entry route.Interface) bool { return entry.LUID == exclude })
	if err != nil {
		logging.Printf("network: the routes of other tunnels could not be read, none is set apart: %v", err)
	}
	return carriersOf(interfacesOf(waysOut), captures, interfaceLink), nil
}

func carriersOf(
	waysOut []route.Gateway, captures []route.Capture, linkOf func(luid uint64) (Link, bool),
) []Carrier {
	var carriers []Carrier
	for _, way := range waysOut {
		if slices.ContainsFunc(captures, func(capture route.Capture) bool { return capture.Index == way.Index }) {
			continue
		}
		if link, carries := linkOf(way.LUID); carries {
			carriers = append(carriers, Carrier{Gateway: way, Transport: link.Transport, PointToPoint: link.PointToPoint})
		}
	}
	return carriers
}

// identified fingerprints the network on [link] and asks [ssid] for its
// name only once the network is recognised Wi-Fi: the read is a system call.
func identified(link Link, addresses []netip.Prefix, gateway netip.Addr, ssid func() string) Network {
	fingerprint := link.fingerprint(addresses, gateway)
	if !fingerprint.Known() {
		return Network{}
	}
	network := Network{Fingerprint: fingerprint}
	if link.Transport == TransportWiFi {
		network.Name = ssid()
	}
	return network
}

// interfacesOf keeps each interface once, in the order of its first way out,
// with its IPv4 next hop where it has one.
func interfacesOf(waysOut []route.Gateway) []route.Gateway {
	found := make([]route.Gateway, 0, len(waysOut))
	positions := make(map[uint64]int, len(waysOut))
	for _, wayOut := range waysOut {
		hop := wayOut.NextHop
		if hop.IsUnspecified() {
			hop = netip.Addr{}
		}
		position, seen := positions[wayOut.LUID]
		if !seen {
			positions[wayOut.LUID] = len(found)
			wayOut.NextHop = hop
			found = append(found, wayOut)
			continue
		}
		known := &found[position]
		if hop.IsValid() && (!known.NextHop.IsValid() || (hop.Is4() && !known.NextHop.Is4())) {
			known.NextHop = hop
		}
	}
	return found
}

// sortedAddresses puts IPv4 first and then sorts by address, so the fingerprint
// does not depend on table order.
func sortedAddresses(addresses []netip.Prefix) []netip.Prefix {
	slices.SortFunc(addresses, func(left, right netip.Prefix) int {
		if left.Addr().Is4() != right.Addr().Is4() {
			if left.Addr().Is4() {
				return -1
			}
			return 1
		}
		return left.Addr().Compare(right.Addr())
	})
	return addresses
}
