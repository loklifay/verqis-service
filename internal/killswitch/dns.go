package killswitch

import (
	"fmt"
	"net/netip"
)

// The DNS guard replaces blockDNS, which amneziawg-windows drops once the routes are ours
// (`Table = off`). Without it multi-homed resolution asks the local router first.
// Within a sublayer the highest matching weight wins.
const (
	dnsPort = 53

	// Named beside 53 so an exception covers the resolver, not one protocol.
	dnsOverTLSPort = 853

	// Blocked only towards addresses that serve DNS alone.
	httpsPort = 443

	weightBlock  = 4
	weightPermit = 8
)

// Plain DNS is what a stub resolver leaks on, the encrypted pair what a browser
// uses instead. Both go on TCP and UDP, as HTTP/3 and DNS-over-QUIC use UDP.
var (
	plainDNSPorts     = []uint16{dnsPort}
	encryptedDNSPorts = []uint16{httpsPort, dnsOverTLSPort}

	// An exception names a machine, not one way of reaching it.
	exceptionPorts = []uint16{dnsPort, dnsOverTLSPort}
)

// Public resolver addresses that serve DNS and nothing else. A candidate is
// checked by resolving it: names like cloudflare-dns.com answer with anycast
// shared by sites.
var encryptedResolvers = []netip.Addr{
	// Cloudflare, in its three flavours.
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("1.0.0.1"),
	netip.MustParseAddr("1.1.1.2"),
	netip.MustParseAddr("1.0.0.2"),
	netip.MustParseAddr("1.1.1.3"),
	netip.MustParseAddr("1.0.0.3"),
	netip.MustParseAddr("2606:4700:4700::1111"),
	netip.MustParseAddr("2606:4700:4700::1001"),
	netip.MustParseAddr("2606:4700:4700::1112"),
	netip.MustParseAddr("2606:4700:4700::1002"),
	netip.MustParseAddr("2606:4700:4700::1113"),
	netip.MustParseAddr("2606:4700:4700::1003"),

	// Google.
	netip.MustParseAddr("8.8.8.8"),
	netip.MustParseAddr("8.8.4.4"),
	netip.MustParseAddr("2001:4860:4860::8888"),
	netip.MustParseAddr("2001:4860:4860::8844"),

	// Quad9: filtering, unfiltered and the one that forwards the subnet.
	netip.MustParseAddr("9.9.9.9"),
	netip.MustParseAddr("149.112.112.112"),
	netip.MustParseAddr("9.9.9.10"),
	netip.MustParseAddr("149.112.112.10"),
	netip.MustParseAddr("9.9.9.11"),
	netip.MustParseAddr("149.112.112.11"),
	netip.MustParseAddr("2620:fe::fe"),
	netip.MustParseAddr("2620:fe::9"),
	netip.MustParseAddr("2620:fe::10"),
	netip.MustParseAddr("2620:fe::fe:10"),
	netip.MustParseAddr("2620:fe::11"),
	netip.MustParseAddr("2620:fe::fe:11"),

	// AdGuard: default, family and non-filtering.
	netip.MustParseAddr("94.140.14.14"),
	netip.MustParseAddr("94.140.15.15"),
	netip.MustParseAddr("94.140.14.15"),
	netip.MustParseAddr("94.140.15.16"),
	netip.MustParseAddr("94.140.14.140"),
	netip.MustParseAddr("94.140.14.141"),
	netip.MustParseAddr("2a10:50c0::ad1:ff"),
	netip.MustParseAddr("2a10:50c0::ad2:ff"),
	netip.MustParseAddr("2a10:50c0::bad1:ff"),
	netip.MustParseAddr("2a10:50c0::bad2:ff"),
	netip.MustParseAddr("2a10:50c0::1:ff"),
	netip.MustParseAddr("2a10:50c0::2:ff"),

	// OpenDNS: the last pair of each family is its encrypted endpoint.
	netip.MustParseAddr("208.67.222.222"),
	netip.MustParseAddr("208.67.220.220"),
	netip.MustParseAddr("208.67.222.123"),
	netip.MustParseAddr("208.67.220.123"),
	netip.MustParseAddr("146.112.41.2"),
	netip.MustParseAddr("146.112.41.3"),
	netip.MustParseAddr("2620:119:35::35"),
	netip.MustParseAddr("2620:119:53::53"),
	netip.MustParseAddr("2620:119:35::123"),
	netip.MustParseAddr("2620:119:53::123"),
	netip.MustParseAddr("2620:119:fc::2"),
	netip.MustParseAddr("2620:119:fc::3"),

	// Yandex: basic, safe and family, encrypted on the same addresses.
	netip.MustParseAddr("77.88.8.8"),
	netip.MustParseAddr("77.88.8.1"),
	netip.MustParseAddr("77.88.8.88"),
	netip.MustParseAddr("77.88.8.2"),
	netip.MustParseAddr("77.88.8.7"),
	netip.MustParseAddr("77.88.8.3"),
	netip.MustParseAddr("2a02:6b8::feed:ff"),
	netip.MustParseAddr("2a02:6b8:0:1::feed:ff"),
	netip.MustParseAddr("2a02:6b8::feed:bad"),
	netip.MustParseAddr("2a02:6b8:0:1::feed:bad"),
	netip.MustParseAddr("2a02:6b8::feed:a11"),
	netip.MustParseAddr("2a02:6b8:0:1::feed:a11"),
}

// DNSGuardState tells the client whether names stay on the tunnel resolver or leak.
type DNSGuardState string

const (
	// The mode that needs the guard is not in play.
	DNSGuardOff DNSGuardState = "off"

	DNSGuardActive DNSGuardState = "active"
	DNSGuardFailed DNSGuardState = "failed"
)

// dnsFamily is a filter's address family, WFP has separate layers per family.
type dnsFamily int

const (
	familyV4 dnsFamily = iota
	familyV6
)

func (f dnsFamily) String() string {
	if f == familyV4 {
		return "IPv4"
	}
	return "IPv6"
}

// dnsMatch is what a filter matches beyond its ports and protocols.
type dnsMatch int

const (
	// The block.
	matchAnything dnsMatch = iota

	// One of the resolvers the tunnel named.
	matchResolvers

	// A local resolver's forwarded queries hit the block anyway.
	matchLoopback

	// The observing resolver forwards from the manager process.
	matchOwnProcess

	// The public encrypted resolvers a browser uses around port 53.
	matchEncrypted

	// Named exceptions, with more ports than the tunnel resolvers.
	matchExceptions

	// This process alone, on 443 and 853, towards the session's encrypted upstream.
	matchOwnUpstream
)

// dnsFilter is one filter without WFP types, so the plan can be tested without a
// machine.
type dnsFilter struct {
	Name      string
	Family    dnsFamily
	Permit    bool
	Weight    uint8
	Match     dnsMatch
	Ports     []uint16
	Resolvers []netip.Addr
}

// planDNSGuard keeps name resolution inside the tunnel. [excepted] are the kill switch
// exceptions, honoured here as a block in one sublayer beats a permit in another.
// [upstream] is opened to this process alone. Without an allowed resolver the plan is empty.
func planDNSGuard(allowed, excepted, upstream []netip.Addr) []dnsFilter {
	resolvers := map[dnsFamily][]netip.Addr{}
	trusted := map[netip.Addr]bool{}
	for _, address := range allowed {
		address = address.Unmap()
		if !address.IsValid() || trusted[address] {
			continue
		}
		trusted[address] = true
		resolvers[familyOf(address)] = append(resolvers[familyOf(address)], address)
	}
	if len(trusted) == 0 {
		return nil
	}
	exceptions := map[dnsFamily][]netip.Addr{}
	for _, address := range excepted {
		address = address.Unmap()
		if !address.IsValid() || trusted[address] {
			continue
		}
		trusted[address] = true
		exceptions[familyOf(address)] = append(exceptions[familyOf(address)], address)
	}

	// Not trusted: these stay blocked for every other process.
	ours := map[dnsFamily][]netip.Addr{}
	for _, address := range upstream {
		address = address.Unmap()
		if !address.IsValid() {
			continue
		}
		ours[familyOf(address)] = append(ours[familyOf(address)], address)
	}

	filters := make([]dnsFilter, 0, 12)
	for _, family := range []dnsFamily{familyV4, familyV6} {
		filters = append(filters, dnsFilter{
			Name:   fmt.Sprintf("Verqis: block DNS outside the tunnel (%s)", family),
			Family: family,
			Weight: weightBlock,
			Ports:  plainDNSPorts,
			Match:  matchAnything,
		})
		if blocked := encryptedFor(family, trusted); len(blocked) > 0 {
			filters = append(filters, dnsFilter{
				Name:      fmt.Sprintf("Verqis: block the public encrypted resolvers (%s)", family),
				Family:    family,
				Weight:    weightBlock,
				Ports:     encryptedDNSPorts,
				Match:     matchEncrypted,
				Resolvers: blocked,
			})
		}
		if named := resolvers[family]; len(named) > 0 {
			filters = append(filters, dnsFilter{
				Name:      fmt.Sprintf("Verqis: permit the tunnel resolvers (%s)", family),
				Family:    family,
				Permit:    true,
				Weight:    weightPermit,
				Ports:     plainDNSPorts,
				Match:     matchResolvers,
				Resolvers: named,
			})
		}
		if named := exceptions[family]; len(named) > 0 {
			filters = append(filters, dnsFilter{
				Name:      fmt.Sprintf("Verqis: permit the named exceptions (%s)", family),
				Family:    family,
				Permit:    true,
				Weight:    weightPermit,
				Ports:     exceptionPorts,
				Match:     matchExceptions,
				Resolvers: named,
			})
		}
		filters = append(filters,
			dnsFilter{
				Name:   fmt.Sprintf("Verqis: permit DNS on loopback (%s)", family),
				Family: family,
				Permit: true,
				Weight: weightPermit,
				Ports:  plainDNSPorts,
				Match:  matchLoopback,
			},
			dnsFilter{
				Name:   fmt.Sprintf("Verqis: permit DNS from the service (%s)", family),
				Family: family,
				Permit: true,
				Weight: weightPermit,
				Ports:  plainDNSPorts,
				Match:  matchOwnProcess,
			},
		)
		if named := ours[family]; len(named) > 0 {
			filters = append(filters, dnsFilter{
				Name: fmt.Sprintf(
					"Verqis: permit the encrypted upstream from the service (%s)", family),
				Family:    family,
				Permit:    true,
				Weight:    weightPermit,
				Ports:     encryptedDNSPorts,
				Match:     matchOwnUpstream,
				Resolvers: named,
			})
		}
	}
	return filters
}

func encryptedFor(family dnsFamily, trusted map[netip.Addr]bool) []netip.Addr {
	blocked := make([]netip.Addr, 0, len(encryptedResolvers))
	for _, address := range encryptedResolvers {
		if familyOf(address) != family || trusted[address] {
			continue
		}
		blocked = append(blocked, address)
	}
	return blocked
}

func familyOf(address netip.Addr) dnsFamily {
	if address.Is4() {
		return familyV4
	}
	return familyV6
}
