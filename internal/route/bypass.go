package route

import (
	"net/netip"
	"slices"
	"time"
)

// A route left behind keeps carrying its address after the rule that laid it moved,
// so a failed delete is tried again by itself.
const (
	firstStaleRetry = 5 * time.Second
	lastStaleRetry  = 5 * time.Minute
)

// localScopes are the ranges whose hosts never sit behind a gateway of the internet,
// multicast only as far as local discovery needs. Same as the client's `localNetworkPrefixes` (testdata/local_networks.json).
var localScopes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/24"),
	netip.MustParsePrefix("239.0.0.0/8"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("ff02::/16"),
}

// LocalScopes is what a session that leaves the local network alone lets past
// the kill switch when its config names no prefixes of its own.
func LocalScopes() []netip.Prefix { return slices.Clone(localScopes) }

func onLinkScope(prefix netip.Prefix) bool {
	return slices.ContainsFunc(localScopes, func(scope netip.Prefix) bool {
		return scope.Bits() <= prefix.Bits() && scope.Contains(prefix.Addr())
	})
}
