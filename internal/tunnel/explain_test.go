package tunnel

import (
	"net/netip"
	"strings"
	"testing"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/geoip"
	"verqis-service/internal/route"
)

func explained(document string) routeTable {
	return tableOf(document)
}

func withSites(mode string, sites ...string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": `+mode+`,
		 "splitTunnelSites": ["`+strings.Join(sites, `", "`)+`"],`,
		1,
	)
}

func noCountry(netip.Addr) (geoip.Country, bool) { return geoip.Country{}, false }

func verdictOf(t *testing.T, table routeTable, name string, address string) RouteVerdict {
	t.Helper()
	verdicts := table.explain(name, []netip.Addr{netip.MustParseAddr(address)}, noCountry)
	if len(verdicts) != 1 {
		t.Fatalf("verdicts = %v, want one", verdicts)
	}
	if verdicts[0].Address != address {
		t.Errorf("address = %q, want %q", verdicts[0].Address, address)
	}
	return verdicts[0]
}

func TestANameRuleIsTheAnswerForItsName(t *testing.T) {
	table := explained(withNames("tunnel", rule("zone", "ru", "bypass")))

	got := verdictOf(t, table, "www.example.ru", "5.8.0.1")
	if got.Direction != "bypass" || got.Reason != reasonRule ||
		got.Rule == nil || *got.Rule != (RouteRule{Kind: "zone", Value: "ru"}) {
		t.Errorf("verdict = %+v", got)
	}

	other := verdictOf(t, table, "example.com", "192.0.2.1")
	if other.Direction != "tunnel" || other.Reason != reasonDefault {
		t.Errorf("a name no rule is about = %+v", other)
	}
}

// The engine's own socket is bound past the tunnel. Anything else addressed to
// the server, the client's SSH among it, goes the way the policy says.
func TestTheServerIsAnAddressLikeAnyOther(t *testing.T) {
	table := explained(withNames("tunnel", rule("zone", "ru", "bypass")))

	got := verdictOf(t, table, "", "203.0.113.10")
	if got.Direction != "tunnel" {
		t.Errorf("verdict = %+v", got)
	}
}

func TestARefusedAddressIsRefusedWhateverItsName(t *testing.T) {
	table := explained(withNames("tunnel",
		rule("zone", "example.com", "bypass"),
		rule("ip", "198.51.100.0/24", "block"),
	))

	got := verdictOf(t, table, "www.example.com", "198.51.100.7")
	if got.Direction != "block" || got.Rule == nil ||
		*got.Rule != (RouteRule{Kind: "ip", Value: "198.51.100.0/24"}) {
		t.Errorf("verdict = %+v", got)
	}
}

func TestAnAddressAnotherNameLaidIsAnsweredByThatNamesRule(t *testing.T) {
	table := explained(withNames("tunnel",
		rule("zone", "ru", "bypass"),
		rule("zone", "ads.example", "block"),
	))
	laid := map[netip.Addr]dnsroute.Holding{
		netip.MustParseAddr("198.51.100.7"): {Direction: dnsroute.DirectionBypass, Name: "bank.ru"},
		netip.MustParseAddr("203.0.113.9"):  {Direction: dnsroute.DirectionBlock, Name: "tracker.ads.example"},
	}
	table.heldBy = func(address netip.Addr) (dnsroute.Holding, bool) {
		held, found := laid[address]
		return held, found
	}

	got := verdictOf(t, table, "cdn.example.com", "198.51.100.7")
	if got.Direction != "bypass" || !got.SharedAddress || got.Rule == nil ||
		*got.Rule != (RouteRule{Kind: "zone", Value: "ru"}) {
		t.Errorf("a default name on a bypassed address = %+v", got)
	}
	refused := verdictOf(t, table, "cdn.example.com", "203.0.113.9")
	if refused.Direction != "block" || !refused.SharedAddress {
		t.Errorf("a default name on a refused address = %+v", refused)
	}
	own := verdictOf(t, table, "www.example.ru", "198.51.100.7")
	if own.SharedAddress || own.Direction != "bypass" {
		t.Errorf("the address's own way = %+v", own)
	}
	unlaid := verdictOf(t, table, "cdn.example.com", "192.0.2.1")
	if unlaid.SharedAddress || unlaid.Reason != reasonDefault {
		t.Errorf("an address nothing laid = %+v", unlaid)
	}
}

func TestARefusedCountryIsNamed(t *testing.T) {
	geoipTable(t, map[string][]string{"ir": {"2.144.0.0/12"}})
	table := explained(withNames("tunnel", rule("geoip", "ir", "block")))

	verdicts := table.explain("", []netip.Addr{netip.MustParseAddr("2.144.1.1")},
		countriesOf(table.routing.Countries))
	got := verdicts[0]
	if got.Direction != "block" || got.Rule == nil ||
		*got.Rule != (RouteRule{Kind: "geoip", Value: "ir"}) {
		t.Errorf("verdict = %+v", got)
	}
}

func TestAnAddressLeftOutOfTheTunnelIsAnsweredByItsPrefix(t *testing.T) {
	table := explained(withSites("2", "198.51.100.0/24"))

	got := verdictOf(t, table, "", "198.51.100.7")
	if got.Direction != "bypass" || got.Reason != reasonRoute || got.Prefix != "198.51.100.0/24" {
		t.Errorf("an excluded address = %+v", got)
	}
	rest := verdictOf(t, table, "", "192.0.2.1")
	if rest.Direction != "tunnel" || rest.Reason != reasonDefault {
		t.Errorf("everything else = %+v", rest)
	}
}

func TestOnlyTheListedAddressesEnterAnIncludingTunnel(t *testing.T) {
	table := explained(withSites("1", "198.51.100.0/24"))

	got := verdictOf(t, table, "", "198.51.100.7")
	if got.Direction != "tunnel" || got.Reason != reasonRoute || got.Prefix != "198.51.100.0/24" {
		t.Errorf("a listed address = %+v", got)
	}
	rest := verdictOf(t, table, "", "192.0.2.1")
	if rest.Direction != "bypass" || rest.Reason != reasonDefault {
		t.Errorf("everything else = %+v", rest)
	}
}

func TestTheLocalNetworkIsAnsweredByTheRouteItTook(t *testing.T) {
	document := strings.Replace(
		withSites("2", "192.168.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true,`,
		1,
	)
	table := explained(document)
	if !table.routing.OwnsRoutes() {
		t.Fatal("the local network bypass did not take the routes over")
	}

	got := verdictOf(t, table, "", "192.168.1.5")
	if got.Direction != "bypass" || got.Reason != reasonRoute || got.Prefix != "192.168.0.0/16" {
		t.Errorf("verdict = %+v", got)
	}
}

func TestATunnelPeerIsAnsweredByTheTunnelsSubnet(t *testing.T) {
	document := strings.Replace(
		withSites("2", "10.0.0.0/8"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, "tunnelSubnets": ["10.8.1.0/24"],`,
		1,
	)

	got := verdictOf(t, explained(document), "", "10.8.1.5")
	if got.Direction != "tunnel" || got.Reason != reasonTunnelSubnet || got.Prefix != "10.8.1.0/24" {
		t.Errorf("verdict = %+v", got)
	}
}

func TestANarrowedLocalNetworkIsAnsweredByTheNetworkTheClientNamed(t *testing.T) {
	document := strings.Replace(
		withSites("2", "169.254.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, "connectedLocalNetworks": ["192.168.0.0/16"],`,
		1,
	)
	table := explained(document)
	table.followed = followedLocalNetworks(table.routing, route.Physical{
		Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7}},
	})

	got := verdictOf(t, table, "", "192.168.1.5")
	if got.Direction != "bypass" || got.Reason != reasonRoute || got.Prefix != "192.168.0.0/16" {
		t.Errorf("an address on the network = %+v", got)
	}
	elsewhere := verdictOf(t, table, "", "192.168.7.5")
	if elsewhere.Direction != "tunnel" || elsewhere.Reason != reasonDefault {
		t.Errorf("an address off the network = %+v", elsewhere)
	}
}

// A network whose gateway no adapter stands near is laid nowhere, and the rest
// of the set decides for it. LAN-03
func TestANetworkWhoseGatewayIsUnreachableGoesWhereTheRestOfTheSetSendsIt(t *testing.T) {
	behind := `"localNetworks": ["10.0.0.0/8", "10.50.0.0/16", "169.254.0.0/16"],
		"localNetworkRoutes": [{"network": "10.50.0.0/16", "gateway": "192.168.10.1"}],`
	away := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("172.20.0.0/16"), LUID: 7}}}
	home := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.10.0/24"), LUID: 7}}}
	at := func(table routeTable, physical route.Physical) RouteVerdict {
		controller := &Controller{table: table, physical: physical}
		return verdictOf(t, controller.tableLocked(), "", "10.50.1.5")
	}

	whole := explained(strings.Replace(
		withSites("2", "10.0.0.0/8", "169.254.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, `+behind,
		1,
	))
	if got := at(whole, away); got.Direction != "bypass" || got.Reason != reasonRoute || got.Prefix != "10.0.0.0/8" {
		t.Errorf("inside a bypassed range = %+v, want past the tunnel by the range", got)
	}

	narrowed := explained(strings.Replace(
		withSites("2", "169.254.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, "connectedLocalNetworks": ["10.0.0.0/8"], `+behind,
		1,
	))
	if got := at(narrowed, away); got.Direction != "tunnel" {
		t.Errorf("with no subnet holding the range = %+v, want the tunnel", got)
	}
	if got := at(narrowed, home); got.Direction != "bypass" || got.Reason != reasonRoute || got.Prefix != "10.50.0.0/16" {
		t.Errorf("beside the gateway = %+v, want past the tunnel by the network", got)
	}
}

func TestAFamilyTheTunnelDoesNotCarryIsSaidToBeOne(t *testing.T) {
	document := strings.Replace(
		withNames("tunnel", rule("zone", "ru", "bypass")),
		`"allowed_ips": ["0.0.0.0/0", "::/0"],`,
		`"allowed_ips": ["0.0.0.0/0"],`,
		1,
	)
	table := explained(document)

	got := verdictOf(t, table, "", "2001:db8::1")
	if got.Direction != "bypass" || got.Reason != reasonFamily {
		t.Errorf("verdict = %+v", got)
	}
}

func TestANameAloneIsAnsweredByItsRuleOrTheDefault(t *testing.T) {
	table := explained(withNames("tunnel", rule("zone", "ru", "bypass")))

	named := table.explain("www.example.ru", nil, noCountry)
	if len(named) != 1 || named[0].Direction != "bypass" || named[0].Address != "" {
		t.Errorf("a name with a rule = %+v", named)
	}
	unnamed := table.explain("example.com", nil, noCountry)
	if len(unnamed) != 1 || unnamed[0].Reason != reasonDefault || unnamed[0].Direction != "tunnel" {
		t.Errorf("a name without one = %+v", unnamed)
	}
}

func portVerdictsOf(document, name string, addresses ...string) RouteAnswer {
	parsed := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		parsed = append(parsed, netip.MustParseAddr(address))
	}
	return explained(document).explainPort(proxyPolicyOf([]byte(document), true, route.Physical{}), name, parsed, noCountry)
}

func onlyVerdict(t *testing.T, answer RouteAnswer) RouteVerdict {
	t.Helper()
	verdicts, ok := answer.Explanations.([]RouteVerdict)
	if !ok || len(verdicts) != 1 {
		t.Fatalf("explanations = %+v, want one verdict", answer.Explanations)
	}
	return verdicts[0]
}

func TestThePortLetsARuleAboutTheNameSettleTheFlow(t *testing.T) {
	document := withNames("tunnel",
		rule("zone", "example.com", "bypass"),
		rule("ip", "198.51.100.0/24", "block"),
	)

	answer := portVerdictsOf(document, "www.example.com", "198.51.100.7")
	got := onlyVerdict(t, answer)
	if answer.Engine != "service" || got.Direction != "bypass" || got.Address != "198.51.100.7" ||
		got.Rule == nil || *got.Rule != (RouteRule{Kind: "zone", Value: "example.com"}) {
		t.Errorf("answer = %+v, verdict = %+v", answer, got)
	}
	if answer.Resolver == nil || answer.Resolver.Route != "network" {
		t.Errorf("resolver = %+v, want the machine's", answer.Resolver)
	}
}

func TestThePortNamesTheRuleThatRefusedAnAddress(t *testing.T) {
	document := withNames("tunnel", rule("ip", "198.51.100.0/24", "block"))

	got := onlyVerdict(t, portVerdictsOf(document, "", "198.51.100.7"))
	if got.Direction != "block" || got.Reason != reasonRule ||
		got.Rule == nil || *got.Rule != (RouteRule{Kind: "ip", Value: "198.51.100.0/24"}) {
		t.Errorf("verdict = %+v", got)
	}
}

func TestTheNarrowestRefusingAddressRuleIsNamedByTheTunnelAndThePort(t *testing.T) {
	document := withNames("tunnel",
		rule("ip", "198.51.100.0/24", "block"),
		rule("ip", "198.51.100.0/28", "block"),
	)
	want := RouteRule{Kind: "ip", Value: "198.51.100.0/28"}

	if got := verdictOf(t, explained(document), "", "198.51.100.7"); got.Rule == nil || *got.Rule != want {
		t.Errorf("the tunnel's verdict = %+v", got)
	}
	if got := onlyVerdict(t, portVerdictsOf(document, "", "198.51.100.7")); got.Rule == nil || *got.Rule != want {
		t.Errorf("the port's verdict = %+v", got)
	}
}

func TestAnAddressRuleIsNamedBeforeTheCountryRefusingTheSameAddress(t *testing.T) {
	geoipTable(t, map[string][]string{"ir": {"2.144.0.0/12"}})
	document := withNames("tunnel",
		rule("zone", "example.com", "bypass"),
		rule("ip", "2.144.1.0/24", "block"),
		rule("geoip", "ir", "block"),
	)
	table := explained(document)
	address := []netip.Addr{netip.MustParseAddr("2.144.1.1")}
	want := RouteRule{Kind: "ip", Value: "2.144.1.0/24"}

	tunnel := table.explain("www.example.com", address, countriesOf(table.routing.Countries))
	if len(tunnel) != 1 || tunnel[0].Direction != "block" || tunnel[0].Rule == nil || *tunnel[0].Rule != want {
		t.Errorf("the tunnel's verdict = %+v", tunnel)
	}
	policy := proxyPolicyOf([]byte(document), true, route.Physical{})
	port := onlyVerdict(t, table.explainPort(policy, "", address, countriesOf(table.routing.Countries)))
	if port.Direction != "block" || port.Rule == nil || *port.Rule != want {
		t.Errorf("the port's verdict = %+v", port)
	}
}

func TestThePortAnswersAnExcludedAddressByItsPrefix(t *testing.T) {
	document := withSites("2", "198.51.100.0/24")

	excluded := onlyVerdict(t, portVerdictsOf(document, "", "198.51.100.7"))
	if excluded.Direction != "bypass" || excluded.Reason != reasonRoute || excluded.Prefix != "198.51.100.0/24" {
		t.Errorf("an excluded address = %+v", excluded)
	}
	rest := portVerdictsOf(document, "example.com", "192.0.2.1")
	if got := onlyVerdict(t, rest); got.Direction != "tunnel" {
		t.Errorf("everything else = %+v", got)
	}
	if rest.Resolver == nil || rest.Resolver.Route != "tunnel" {
		t.Errorf("resolver = %+v, want the tunnel's", rest.Resolver)
	}
}

func TestAPortWithoutRulesAnswersWithTheDefaultAlone(t *testing.T) {
	document := withNames("bypass", rule("ip", "198.51.100.0/24", "block"))
	table := proxyPlanFrom([]byte(document), false).table

	answer := table.explainPort(proxyPolicyOf([]byte(document), false, route.Physical{}), "",
		[]netip.Addr{netip.MustParseAddr("198.51.100.7")}, noCountry)
	if got := onlyVerdict(t, answer); got.Direction != "tunnel" || got.Reason != reasonDefault || got.Rule != nil {
		t.Errorf("verdict = %+v", got)
	}
}

func TestAnIncludingListOfProgramsLeavesEveryOtherProgramOnTheNetwork(t *testing.T) {
	document := strings.Replace(
		withSites("1", "198.51.100.0/24"),
		`"config_version": 0,`,
		`"config_version": 0,
		 "appSplitTunnelType": 1,
		 "splitTunnelApps": ["C:/Program Files/App/app.exe"],`,
		1,
	)
	table := explained(document)

	listed := verdictOf(t, table, "", "198.51.100.7")
	if listed.Direction != "tunnel" || listed.Prefix != "198.51.100.0/24" {
		t.Errorf("a listed address = %+v", listed)
	}
	rest := verdictOf(t, table, "", "192.0.2.1")
	if rest.Direction != "bypass" {
		t.Errorf("everything else = %+v, want the network the tunnel's default loses to", rest)
	}
}
