package tunnel

import (
	"net/netip"
	"slices"
	"testing"

	"verqis-service/internal/route"
)

func TestAnXrayAdapterUnderAnIncludingListCarriesRulesAndResolvers(t *testing.T) {
	raw := []byte(`{
		"appSplitTunnelType": 1,
		"splitTunnelApps": ["C:/Program Files/App/app.exe"],
		"splitTunnelType": 1,
		"splitTunnelSites": ["198.51.100.0/24"]
	}`)

	routes := must(xrayIncludedRoutes(raw, []netip.Addr{netip.MustParseAddr("1.1.1.1")}))

	for _, wanted := range []string{"0.0.0.0/0", "::/0", "198.51.100.0/24", "1.1.1.1/32"} {
		if !slices.Contains(routes, netip.MustParsePrefix(wanted)) {
			t.Errorf("no route for %s in %v", wanted, routes)
		}
	}
}

// The core asks a written prefix before a country, so the routes laid for
// everyone outside the list must too.
func TestAnXrayAdapterLeavesACountryRangeAWrittenBypassHolds(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.0.0.0/8", "77.88.0.0/16"}})
	raw := []byte(`{
		"appSplitTunnelType": 1,
		"splitTunnelApps": ["C:/Program Files/App/app.exe"],
		"splitTunnelType": 1,
		"splitTunnelSites": [],
		"domainRules": [
			{"kind": "geoip", "value": "ru", "direction": "tunnel"},
			{"kind": "ip", "value": "5.8.0.0/16", "direction": "bypass"},
			{"kind": "ip", "value": "77.0.0.0/8", "direction": "bypass"}
		]
	}`)

	routes := must(xrayIncludedRoutes(raw, nil))

	for _, prefix := range routes {
		if prefix.Bits() > 0 && (prefix.Contains(netip.MustParseAddr("5.8.1.1")) ||
			prefix.Contains(netip.MustParseAddr("77.88.1.1"))) {
			t.Errorf("%s carries an address a written rule sends past the tunnel", prefix)
		}
	}
	if !slices.Contains(routes, netip.MustParsePrefix("5.9.0.0/16")) {
		t.Errorf("the rest of the country is not laid: %v", routes)
	}
}

func TestAnXrayAdapterLeavesASiteRangeAWrittenBypassHolds(t *testing.T) {
	raw := []byte(`{
		"appSplitTunnelType": 1,
		"splitTunnelApps": ["C:/Program Files/App/app.exe"],
		"splitTunnelType": 1,
		"splitTunnelSites": ["5.0.0.0/8"],
		"domainRules": [
			{"kind": "ip", "value": "5.0.0.0/8", "direction": "tunnel"},
			{"kind": "ip", "value": "5.8.0.0/16", "direction": "bypass"}
		]
	}`)

	routes := must(xrayIncludedRoutes(raw, nil))

	for _, prefix := range routes {
		if prefix.Bits() > 0 && prefix.Contains(netip.MustParseAddr("5.8.1.1")) {
			t.Errorf("%s carries an address a written rule sends past the tunnel", prefix)
		}
	}
	if !slices.Contains(routes, netip.MustParsePrefix("5.9.0.0/16")) {
		t.Errorf("the rest of the site is not laid: %v", routes)
	}
}

func TestAnXrayAdapterWithoutAnIncludingListKeepsTheSplitDefault(t *testing.T) {
	for _, raw := range []string{
		`{}`,
		`{"appSplitTunnelType": 2, "splitTunnelApps": ["C:/App/app.exe"]}`,
		`{"appSplitTunnelType": 1, "splitTunnelApps": []}`,
	} {
		if routes := must(xrayIncludedRoutes([]byte(raw), nil)); routes != nil {
			t.Errorf("%s laid %v, want the split default", raw, routes)
		}
	}
}

func TestAResolverThatIsAlsoAListedSiteIsLaidOnce(t *testing.T) {
	raw := []byte(`{
		"appSplitTunnelType": 1,
		"splitTunnelApps": ["C:/Program Files/App/app.exe"],
		"splitTunnelType": 1,
		"splitTunnelSites": ["1.0.0.1/32"]
	}`)

	routes := must(xrayIncludedRoutes(raw, []netip.Addr{netip.MustParseAddr("1.0.0.1")}))

	count := 0
	for _, route := range routes {
		if route == netip.MustParsePrefix("1.0.0.1/32") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("1.0.0.1/32 laid %d times in %v; Windows refuses the second", count, routes)
	}
}

// Seen on a laptop 2026-10-10: SSH from the LAN died under an XRay session with
// the soft kill switch, which let no local prefix through.
func TestAnXraySessionThatLeavesTheLanAloneLetsItPastTheKillSwitch(t *testing.T) {
	bypass := xrayBypass([]byte(`{"protocol": "xray", "bypassLocalNetwork": true}`)).on(route.Physical{})
	if !slices.Contains(bypass, netip.MustParsePrefix("192.168.0.0/16")) {
		t.Errorf("bypass = %v, want the private ranges", bypass)
	}
	if bypass := xrayBypass([]byte(`{"protocol": "xray"}`)).on(route.Physical{}); bypass != nil {
		t.Errorf("bypass = %v without the switch, want none", bypass)
	}
}

func TestAnXraySessionLetsIPv6PastTheKillSwitchOnlyWhenItLeavesTheTunnel(t *testing.T) {
	everything := netip.MustParsePrefix("::/0")
	if bypass := xrayBypass([]byte(`{"protocol": "xray", "ipv6Mode": "bypass"}`)).on(route.Physical{}); !slices.Contains(bypass, everything) {
		t.Errorf("bypass = %v past the tunnel, want ::/0", bypass)
	}
	if bypass := xrayBypass([]byte(`{"protocol": "xray", "ipv6Mode": "block"}`)).on(route.Physical{}); bypass != nil {
		t.Errorf("bypass = %v when refused, want none", bypass)
	}
}

func TestAnXraySessionLetsPastTheKillSwitchTheNetworksTheClientNamed(t *testing.T) {
	bypass := xrayBypass([]byte(`{"protocol": "xray", "bypassLocalNetwork": true,
		"localNetworks": ["192.168.0.0/16", "100.64.5.0/24"]}`)).on(route.Physical{})
	if !slices.Contains(bypass, netip.MustParsePrefix("100.64.5.0/24")) {
		t.Errorf("bypass = %v, want the network named by hand", bypass)
	}
}

func TestAnXraySessionLetsPastTheKillSwitchOnlyTheConnectedPartOfANarrowedNetwork(t *testing.T) {
	permits := xrayBypass([]byte(`{"protocol": "xray", "bypassLocalNetwork": true,
		"localNetworks": ["10.0.0.0/8", "169.254.0.0/16", "192.168.0.0/16"],
		"connectedLocalNetworks": ["10.0.0.0/8", "192.168.0.0/16"]}`))

	home := route.Physical{Connected: []route.Subnet{
		{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), LUID: 8},
	}}
	want := []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("192.168.1.0/24")}
	if got := permits.on(home); !slices.Equal(got, want) {
		t.Errorf("bypass = %v at home, want %v", got, want)
	}
	if got, want := permits.on(route.Physical{}), want[:1]; !slices.Equal(got, want) {
		t.Errorf("bypass = %v with no network, want %v", got, want)
	}
}

func TestAnXraySessionReadsTheNetworksBehindAGatewayOfItsLocalNetworks(t *testing.T) {
	routes := xrayLocalRoutes([]byte(`{"protocol": "xray", "bypassLocalNetwork": true,
		"localNetworks": ["10.50.0.0/16", "192.168.0.0/16"],
		"localNetworkRoutes": [
			{"network": "10.50.0.0/16", "gateway": "192.168.10.1"},
			{"network": "10.60.0.0/16", "gateway": "192.168.10.1"}
		]}`))

	want := []route.LocalRoute{{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: netip.MustParseAddr("192.168.10.1")}}
	if !slices.Equal(routes, want) {
		t.Errorf("local routes = %v, want %v", routes, want)
	}
}

func TestAnXraySessionLetsANetworkBehindAGatewayPastTheKillSwitchOnlyBesideIt(t *testing.T) {
	permits := xrayBypass([]byte(`{"protocol": "xray", "bypassLocalNetwork": true,
		"localNetworks": ["10.50.0.0/16", "169.254.0.0/16"],
		"localNetworkRoutes": [{"network": "10.50.0.0/16", "gateway": "192.168.10.1"}]}`))
	home := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.10.0/24"), LUID: 7}}}
	fixed := netip.MustParsePrefix("169.254.0.0/16")
	office := netip.MustParsePrefix("10.50.0.0/16")

	if got, want := permits.on(home), []netip.Prefix{fixed, office}; !slices.Equal(got, want) {
		t.Errorf("bypass = %v beside the gateway, want %v", got, want)
	}
	if got, want := permits.on(route.Physical{}), []netip.Prefix{fixed}; !slices.Equal(got, want) {
		t.Errorf("bypass = %v away from it, want %v", got, want)
	}
}
