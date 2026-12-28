package route

import (
	"math"
	"net/netip"
	"slices"

	"go4.org/netipx"
)

// Capture is another adapter whose routes, all longer than `/0`, take traffic
// from a tunnel holding the default route.
type Capture struct {
	Name        string
	Description string
	Index       uint32

	// The families in which its routes cover most of the public space, at least one is true.
	IPv4 bool
	IPv6 bool
}

// Captures answers which adapters, [own] aside, outrank a tunnel over most of the
// public space. A VPN to one office takes only a sliver.
func Captures(interfaces []Interface, routes []Route, own func(Interface) bool) []Capture {
	type families struct{ v4, v6 []netip.Prefix }
	prefixes := make(map[uint32]families, len(interfaces))
	for _, entry := range interfaces {
		if entry.State == interfaceUp && !own(entry) {
			prefixes[entry.Index] = families{}
		}
	}
	for _, entry := range routes {
		held, eligible := prefixes[entry.Index]
		if !eligible || entry.Destination.Bits() <= 0 {
			continue
		}
		if entry.Destination.Addr().Is4() {
			held.v4 = append(held.v4, entry.Destination)
		} else {
			held.v6 = append(held.v6, entry.Destination)
		}
		prefixes[entry.Index] = held
	}

	found := []Capture{}
	for _, entry := range interfaces {
		held, eligible := prefixes[entry.Index]
		if !eligible {
			continue
		}
		capture := Capture{
			Name:        entry.Name,
			Description: entry.Description,
			Index:       entry.Index,
			IPv4:        coversMost(held.v4, publicV4),
			IPv6:        coversMost(held.v6, publicV6),
		}
		if capture.IPv4 || capture.IPv6 {
			found = append(found, capture)
		}
	}
	return found
}

// LoopbackResolvers names the adapters, [own] aside, whose resolver is on this
// machine, as WARP, AdGuard Home and dnscrypt-proxy set up.
func LoopbackResolvers(interfaces []Interface, own func(Interface) bool) []string {
	found := []string{}
	for _, entry := range interfaces {
		if entry.State != interfaceUp || own(entry) {
			continue
		}
		if slices.ContainsFunc(entry.Resolvers, netip.Addr.IsLoopback) {
			found = append(found, entry.Name)
		}
	}
	return found
}

const interfaceUp = "up"

var (
	publicV4 = publicSpace("0.0.0.0/0",
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/3",
	)
	publicV6 = publicSpace("2000::/3", "2001:db8::/32")
)

// space is a set of addresses and half its size.
type space struct {
	set  *netipx.IPSet
	half float64
}

func publicSpace(whole string, reserved ...string) space {
	var builder netipx.IPSetBuilder
	builder.AddPrefix(netip.MustParsePrefix(whole))
	for _, prefix := range reserved {
		builder.RemovePrefix(netip.MustParsePrefix(prefix))
	}
	set, err := builder.IPSet()
	if err != nil {
		panic(err)
	}
	return space{set: set, half: sizeOf(set.Prefixes()) / 2}
}

// coversMost takes [prefixes] of the family of [public] alone.
func coversMost(prefixes []netip.Prefix, public space) bool {
	// Overlaps only shrink what is covered, so too small a sum settles it without a set.
	if sizeOf(prefixes) <= public.half {
		return false
	}
	var builder netipx.IPSetBuilder
	for _, prefix := range prefixes {
		builder.AddPrefix(prefix.Masked())
	}
	builder.Intersect(public.set)
	covered, err := builder.IPSet()
	if err != nil {
		return false
	}
	return sizeOf(covered.Prefixes()) > public.half
}

// sizeOf is a float: half of the 2^125 public IPv6 addresses needs no more
// precision.
func sizeOf(prefixes []netip.Prefix) float64 {
	var total float64
	for _, prefix := range prefixes {
		total += math.Ldexp(1, prefix.Addr().BitLen()-prefix.Bits())
	}
	return total
}
