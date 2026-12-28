package tunnel

import (
	"net/netip"
	"slices"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/netid"
	"verqis-service/internal/proxy"
	"verqis-service/internal/route"
)

// How a session hands traffic over.
const (
	// ProxyOff: the session takes the default route away from the machine.
	ProxyOff = ""

	// A port on loopback: this machine only, and only what asked for it.
	ProxyLoopback = "loopback"

	// ProxyShare: the same port, heard by the local network.
	ProxyShare = "share"
)

// defaultProxyPort serves a document that asks for the mode without a port.
const defaultProxyPort = 1080

// ProxySession is the proxy half of the client config: with it the session raises a
// port instead of an adapter, never both.
type ProxySession struct {
	Mode     string
	Port     int
	User     string
	Password string

	// Rules says whether the policy acts inside the session, on by default.
	Rules bool
}

func (p ProxySession) Wanted() bool {
	return p.Mode == ProxyLoopback || p.Mode == ProxyShare
}

// Shared answers whether the port is heard beyond this machine.
func (p ProxySession) Shared() bool { return p.Mode == ProxyShare }

// Listen is loopback, or the unspecified address when shared, since the machine may
// stand on several networks.
func (p ProxySession) Listen() netip.AddrPort {
	port := uint16(p.Port)
	if port == 0 {
		port = defaultProxyPort
	}
	if p.Shared() {
		return netip.AddrPortFrom(netip.IPv4Unspecified(), port)
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
}

func ProxySessionFrom(raw []byte) ProxySession {
	document, _ := jsondoc.Decode(raw)
	return proxySessionOf(document)
}

func proxySessionOf(document map[string]any) ProxySession {
	block, ok := document["proxy"].(map[string]any)
	if !ok {
		return ProxySession{}
	}
	session := ProxySession{
		Mode:     jsondoc.Text(block["mode"]),
		Port:     intField(block, "port"),
		User:     jsondoc.Text(block["user"]),
		Password: jsondoc.Text(block["password"]),
		Rules:    true,
	}
	if enabled, said := block["rules"].(bool); said {
		session.Rules = enabled
	}
	if session.Mode != ProxyLoopback && session.Mode != ProxyShare {
		return ProxySession{}
	}
	return session
}

// proxyPlan is what a port decides by: its policy on a network, and the table that
// explains it.
type proxyPlan struct {
	policyOn func(route.Physical) proxy.Policy
	table    routeTable
}

// proxyPlanOf derives the listener's policy from the tunnel's document: the
// name rules, the owned routes or AllowedIPs, and the physical default route
// beneath, so a port and an adapter decide alike.
func proxyPlanOf(document map[string]any, rules bool) (proxyPlan, error) {
	routing, err := routingWithCountriesOf(document)
	if err != nil {
		return proxyPlan{}, err
	}
	table := routeTableOf(document, routing)
	accepted := table.allowed
	floor := []netip.Prefix{everythingV4, everythingV6}
	if !rules {
		// Rules off: the session is only a way in.
		policy := proxy.Policy{
			Names:  dnsroute.Rules{Default: dnsroute.DirectionTunnel},
			Tunnel: accepted,
			Bypass: floor,
		}
		return proxyPlan{
			policyOn: func(route.Physical) proxy.Policy { return policy },
			// No reason is borrowed from a rule the listener ignores.
			table: routeTableOf(document, NameRouting{}),
		}, nil
	}
	return proxyPlan{
		policyOn: func(physical route.Physical) proxy.Policy {
			return portPolicy(routing, accepted, floor, physical)
		},
		table: table,
	}, nil
}

func portPolicy(routing NameRouting, accepted, floor []netip.Prefix, physical route.Physical) proxy.Policy {
	policy := proxy.Policy{
		Names:   routing.Rules,
		Tunnel:  accepted,
		Bypass:  append(slices.Clip(bypassPermits(routing, physical)), floor...),
		Refused: routing.RefusedPrefixes,
		Held:    routing.HeldRefusals,
	}
	if routing.OwnsRoutes() {
		policy.Tunnel = routing.TunnelPrefixes
	}
	if policy.Names.Default == "" {
		policy.Names.Default = dnsroute.DirectionTunnel
	}
	return policy
}

// ProxyAddress is where a neighbour on one network dials the shared port.
type ProxyAddress struct {
	Address   netip.Addr
	Transport netid.Transport
}

// ReachableAddresses are a private address on each network the machine stands
// on. An adapter with no default route (a container's, a hypervisor's) or
// another VPN's is no network a neighbour stands on.
func ReachableAddresses() []ProxyAddress {
	carriers, err := netid.Carriers(0)
	if err != nil {
		return nil
	}
	addresses, err := route.Addresses()
	if err != nil {
		return nil
	}
	return reachableOn(carriers, addresses)
}

// reachableOn names each network once: IPv4 over IPv6, then the better way out,
// then the lower address, so the answer is independent of table order.
func reachableOn(carriers []netid.Carrier, addresses map[uint64][]netip.Prefix) []ProxyAddress {
	var reachable []ProxyAddress
	named := map[uint64]bool{}
	for _, fourth := range []bool{true, false} {
		for _, carrier := range carriers {
			if named[carrier.LUID] {
				continue
			}
			var found []netip.Addr
			for _, held := range addresses[carrier.LUID] {
				if address := held.Addr().Unmap(); address.IsPrivate() && address.Is4() == fourth {
					found = append(found, address)
				}
			}
			if len(found) > 0 {
				named[carrier.LUID] = true
				reachable = append(reachable, ProxyAddress{slices.MinFunc(found, netip.Addr.Compare), carrier.Transport})
			}
		}
	}
	return reachable
}
