package tunnel

import (
	"fmt"
	"net/netip"
	"slices"

	"verqis-service/internal/geoip"
	"verqis-service/internal/geostore"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/route"
	"verqis.local/netkit/localnet"
)

// xrayIncludedRoutes is [includedRoutes] for an XRay session. The core's router
// never sees a program outside an including list, so what rules send into the
// tunnel for every program is laid as routes. Nil keeps the split default.
func xrayIncludedRoutes(raw []byte, resolvers []netip.Addr) ([]netip.Prefix, error) {
	document, ok := jsondoc.Decode(raw)
	if !ok || appSplitOf(document).Mode != "include" {
		return nil, nil
	}
	routes := []netip.Prefix{everythingV4, everythingV6}
	if splitMode(document) == splitInclude {
		routes = append(routes, splitSitesOf(document)...)
	}
	countries, err := countriesIntoTunnel(document)
	if err != nil {
		return nil, err
	}
	routes = append(routes, countries...)
	for _, resolver := range resolvers {
		routes = append(routes, netip.PrefixFrom(resolver, resolver.BitLen()))
	}
	return uniquePrefixes(routes), nil
}

// xrayPermits are what the kill switch lets past an XRay session: [fixed] on
// any network, [candidates] as far as the network under the tunnel holds them,
// and the networks of [routes] while an adapter stands near their gateway.
type xrayPermits struct {
	fixed      []netip.Prefix
	candidates []netip.Prefix
	routes     []route.LocalRoute
}

func (p xrayPermits) followsNetwork() bool { return len(p.candidates) > 0 || len(p.routes) > 0 }

func (p xrayPermits) on(physical route.Physical) []netip.Prefix {
	if !p.followsNetwork() {
		return p.fixed
	}
	return slices.Concat(p.fixed,
		localnet.Narrow(p.candidates, physical.ConnectedPrefixes()),
		physical.WithLocalRoutes(p.routes).ReachableLocalNetworks())
}

// xrayBypass reads the permits of a session whose client keeps the local network
// out of the tunnel by a flag. IPv6 past the tunnel has no route into the adapter.
func xrayBypass(raw []byte) xrayPermits {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return xrayPermits{}
	}
	var permits xrayPermits
	if boolField(document, "bypassLocalNetwork") {
		if permits.fixed = prefixList(document["localNetworks"]); len(permits.fixed) == 0 {
			permits.fixed = route.LocalScopes()
		}
		permits.candidates = prefixList(document["connectedLocalNetworks"])
		permits.routes = localRoutesOf(document["localNetworkRoutes"], permits.fixed)
		followed := NameRouting{ConnectedLocalNetworks: permits.candidates, LocalRoutes: permits.routes}.followedNetworks()
		permits.fixed = slices.DeleteFunc(permits.fixed, func(prefix netip.Prefix) bool {
			return slices.Contains(followed, prefix)
		})
	}
	if field(document, "ipv6Mode") == "bypass" {
		permits.fixed = append(permits.fixed, everythingV6)
	}
	return permits
}

// xrayLocalRoutes are the local routes of an XRay session.
func xrayLocalRoutes(raw []byte) []route.LocalRoute { return xrayBypass(raw).routes }

// countriesIntoTunnel reads the table only when a country goes into the tunnel,
// and leaves to the default what a written address past it holds.
func countriesIntoTunnel(document map[string]any) ([]netip.Prefix, error) {
	var wanted []geoip.Country
	for _, country := range countryList(ruleList(document["domainRules"])) {
		if country.Direction == geoip.IntoTunnel {
			wanted = append(wanted, country)
		}
	}
	if len(wanted) == 0 {
		return nil, nil
	}
	release := geostore.Pin()
	sets, err := geoip.Prefixes(geoipTablePath, wanted)
	release()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCountryTable, err)
	}
	return writtenAddressesOf(document).cut(sets).Tunnel, nil
}
