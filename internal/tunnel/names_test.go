package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/flowcond"
	"verqis-service/internal/geoip"
	"verqis-service/internal/geoip/geoiptest"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/route"
	"verqis.local/netkit/geotable/geotabletest"
	"verqis.local/netkit/rulelist"
)

// withNames puts the name half of a policy into a client config.
func withNames(defaultDirection string, rules ...string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelDefault": "`+defaultDirection+`",
		 "domainRules": [`+strings.Join(rules, ", ")+`],`,
		1,
	)
}

func rule(kind, value, direction string) string {
	return `{"kind": "` + kind + `", "value": "` + value +
		`", "direction": "` + direction + `"}`
}

func tableLine(t *testing.T, document string) string {
	t.Helper()
	config, err := WgQuickFromClientJSON([]byte(document))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, line := range strings.Split(config, "\n") {
		if strings.HasPrefix(line, "Table = ") {
			return strings.TrimPrefix(line, "Table = ")
		}
	}
	return ""
}

func TestABypassRuleTakesTheRoutesOverFromTheTunnel(t *testing.T) {
	document := withNames("tunnel", rule("zone", "ru", "bypass"))

	if got := tableLine(t, document); got != "off" {
		t.Fatalf("Table = %q, want off", got)
	}
}

func TestNamesThatAgreeWithTheDefaultLeaveTheRoutesAlone(t *testing.T) {
	document := withNames("bypass", rule("zone", "ru", "tunnel"))

	if got := tableLine(t, document); got != "" {
		t.Fatalf("Table = %q, want no line at all", got)
	}
}

// The client lists no address when only names disagree with an open default,
// and says so with an empty including list (upstream #3375, for names).
func includingNothingListed(document string) string {
	return strings.Replace(document, `"config_version": 0,`,
		`"config_version": 0, "splitTunnelType": 1, "splitTunnelSites": [],`, 1)
}

func TestTunnelNamesUnderAnOpenDefaultSendOnlyTheirAnswersIn(t *testing.T) {
	document := includingNothingListed(withNames("bypass", rule("zone", "ru", "tunnel")))
	routing := routingOf([]byte(document))

	if got := tableLine(t, document); got != "off" {
		t.Fatalf("Table = %q, want off", got)
	}
	if len(routing.TunnelPrefixes) != 0 {
		t.Errorf("tunnel routes = %v, want none before an answer", routing.TunnelPrefixes)
	}
	if got := allowedLine(t, document); got != "0.0.0.0/0, ::/0" {
		t.Errorf("AllowedIPs = %q, want the peer to accept whatever is answered in", got)
	}
}

func TestAnEmptyIncludingListWithNothingAnsweredInIsWhatItWasWithout(t *testing.T) {
	plain := withNames("bypass", rule("zone", "ru", "bypass"))
	document := includingNothingListed(plain)

	if got, want := tableLine(t, document), tableLine(t, plain); got != want {
		t.Errorf("Table = %q, want %q as without the list", got, want)
	}
	if got, want := routingOf([]byte(document)).TunnelPrefixes, routingOf([]byte(plain)).TunnelPrefixes; !slices.Equal(got, want) {
		t.Errorf("tunnel routes = %v, want %v as without the list", got, want)
	}
}

func TestAConfigWithoutNameRulesIsUntouched(t *testing.T) {
	if got := tableLine(t, awgClientJSON()); got != "" {
		t.Fatalf("Table = %q, want no line at all", got)
	}
}

func TestTheRoutesWeOwnAreTheAllowedAddresses(t *testing.T) {
	document := withNames("tunnel", rule("zone", "ru", "bypass"))
	routing := routingOf([]byte(document))

	if !routing.OwnsRoutes() {
		t.Fatal("a bypass rule did not take the routes over")
	}
	if len(routing.TunnelPrefixes) == 0 {
		t.Fatal("the routes were taken over and left empty")
	}

	line := allowedLine(t, document)
	for _, prefix := range routing.TunnelPrefixes {
		if !strings.Contains(line, prefix.String()) {
			t.Errorf("%v is a route of ours and not an allowed address", prefix)
		}
	}
}

func TestTheLocalBypassKeepsAPrivateResolverInTheTunnel(t *testing.T) {
	document := strings.Replace(
		strings.Replace(awgClientJSON(), `"dns1": "1.1.1.1",`, `"dns1": "172.29.172.254",`, 1),
		`"config_version": 0,`,
		`"config_version": 0,
		 "bypassLocalNetwork": true,
		 "splitTunnelType": 2,
		 "splitTunnelSites": ["172.16.0.0/12", "192.168.0.0/16"],`,
		1,
	)
	routing := routingOf([]byte(document))

	want := netip.MustParsePrefix("172.29.172.254/32")
	if !slices.Contains(routing.TunnelPrefixes, want) {
		t.Fatalf("%s is not kept in the tunnel: %v", want, routing.TunnelPrefixes)
	}
	open := netip.MustParsePrefix("1.0.0.1/32")
	if slices.Contains(routing.TunnelPrefixes, open) {
		t.Fatalf("%s was given a host route it does not need: %v", open, routing.TunnelPrefixes)
	}
}

func TestTheLocalBypassKeepsOnlyTheResolversTheClientNames(t *testing.T) {
	for _, test := range []struct {
		name string
		kept string
		want []netip.Prefix
	}{
		{"AmneziaDNS", `["172.29.172.254/32"]`, []netip.Prefix{netip.MustParsePrefix("172.29.172.254/32")}},
		{"none", `[]`, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := strings.Replace(
				strings.Replace(awgClientJSON(), `"dns1": "1.1.1.1",`, `"dns1": "192.168.1.2",`, 1),
				`"config_version": 0,`,
				`"config_version": 0,
				 "bypassLocalNetwork": true,
				 "keptResolvers": `+test.kept+`,
				 "splitTunnelType": 2,
				 "splitTunnelSites": ["172.16.0.0/12", "192.168.0.0/16"],`,
				1,
			)
			routing := routingOf([]byte(document))

			home := netip.MustParsePrefix("192.168.1.2/32")
			if slices.Contains(routing.TunnelPrefixes, home) {
				t.Fatalf("the home network's resolver %s is held in the tunnel: %v", home, routing.TunnelPrefixes)
			}
			for _, want := range test.want {
				if !slices.Contains(routing.TunnelPrefixes, want) {
					t.Fatalf("%s is not kept in the tunnel: %v", want, routing.TunnelPrefixes)
				}
			}
		})
	}
}

func TestAProbedResolverIsKeptInTheTunnelAndNeverForwardedTo(t *testing.T) {
	document := strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "bypassLocalNetwork": true,
		 "probedResolvers": ["172.29.172.254"],
		 "splitTunnelType": 2,
		 "splitTunnelSites": ["172.16.0.0/12", "192.168.0.0/16"],`,
		1,
	)
	routing := routingOf([]byte(document))

	want := netip.MustParsePrefix("172.29.172.254/32")
	if !slices.Contains(routing.TunnelPrefixes, want) {
		t.Fatalf("%s is not kept in the tunnel: %v", want, routing.TunnelPrefixes)
	}
	if slices.Contains(routing.Upstream, want.Addr().String()) {
		t.Fatalf("names are forwarded to a resolver only probed: %v", routing.Upstream)
	}
	if !contains(parseAll(t, allowedLine(t, document)), want.Addr()) {
		t.Fatalf("the probe is routed into a peer that does not accept it: %s",
			allowedLine(t, document))
	}
}

func TestTheTunnelsOwnSubnetStaysInTheTunnelUnderTheLANBypass(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
		 "bypassLocalNetwork": true,
		 "tunnelSubnets": ["10.8.1.0/24", "198.18.0.0/24"],`,
	)
	routing := routingOf([]byte(document))

	want := netip.MustParsePrefix("10.8.1.0/24")
	if !slices.Contains(routing.TunnelPrefixes, want) {
		t.Fatalf("%s is not kept in the tunnel: %v", want, routing.TunnelPrefixes)
	}
	if slices.Contains(routing.TunnelPrefixes, netip.MustParsePrefix("198.18.0.0/24")) {
		t.Errorf("a subnet outside every local network got a route of its own: %v", routing.TunnelPrefixes)
	}
	if routing.upstream().Zones.Owns("5.1.8.10.in-addr.arpa") {
		t.Error("the name of a tunnel peer was asked on the local network")
	}
	if !routing.upstream().Zones.Owns("5.2.8.10.in-addr.arpa") {
		t.Error("the rest of 10.0.0.0/8 stopped being local")
	}
}

func TestTheTunnelsOwnSubnetHalfListedIsAcceptedWhole(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
		 "bypassLocalNetwork": true,
		 "splitTunnelType": 1,
		 "splitTunnelSites": ["10.8.1.0/25"],
		 "tunnelSubnets": ["10.8.1.0/24"],`,
	)
	routing := routingOf([]byte(document))
	upper := netip.MustParseAddr("10.8.1.200")

	if !contains(routing.TunnelPrefixes, upper) {
		t.Fatalf("%s is not routed into the tunnel: %v", upper, routing.TunnelPrefixes)
	}
	if !contains(parseAll(t, allowedLine(t, document)), upper) {
		t.Errorf("%s is routed into a peer that does not accept it: %s", upper, allowedLine(t, document))
	}
}

func TestAResolverOnANetworkNamedLocalByHandStaysInTheTunnel(t *testing.T) {
	document := strings.Replace(
		strings.Replace(awgClientJSON(), `"dns1": "1.1.1.1",`, `"dns1": "100.64.5.53",`, 1),
		`"config_version": 0,`,
		`"config_version": 0,
		 "bypassLocalNetwork": true,
		 "splitTunnelType": 2,
		 "splitTunnelSites": ["192.168.0.0/16", "100.64.5.0/24"],
		 "localNetworks": ["192.168.0.0/16", "100.64.5.0/24"],`,
		1,
	)
	routing := routingOf([]byte(document))

	want := netip.MustParsePrefix("100.64.5.53/32")
	if !slices.Contains(routing.TunnelPrefixes, want) {
		t.Fatalf("%s is not kept in the tunnel: %v", want, routing.TunnelPrefixes)
	}
}

func TestTheLocalNetworkTakesTheRoutesOverWithoutANameRule(t *testing.T) {
	document := strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "bypassLocalNetwork": true,
		 "splitTunnelType": 2,
		 "splitTunnelSites": ["192.168.0.0/16", "10.0.0.0/8"],`,
		1,
	)
	routing := routingOf([]byte(document))

	if !routing.OwnsRoutes() {
		t.Fatal("the local network did not take the routes over")
	}
	if !routing.NeedsResolver() {
		t.Fatal("no resolver was raised for the local names of the bypass")
	}
	if len(routing.TunnelPrefixes) == 0 {
		t.Fatal("the routes were taken over and left empty")
	}
	if got := tableLine(t, document); got != "off" {
		t.Errorf("Table = %q, want off", got)
	}
	for _, prefix := range routing.TunnelPrefixes {
		if prefix.String() == "0.0.0.0/0" {
			t.Error("the whole internet is still one of our routes")
		}
	}
}

func TestLocalNamesFollowTheBypassUnlessNamesStayInTheTunnel(t *testing.T) {
	for _, test := range []struct {
		name   string
		fields string
		want   bool
	}{
		{"the bypass", `"bypassLocalNetwork": true,`, true},
		{"the bypass, names only through the tunnel", `"bypassLocalNetwork": true, "tunnelOnlyDns": true,`, false},
		{"the bypass, the network's DNS", `"bypassLocalNetwork": true, "systemDns": true,`, false},
		{"no bypass", `"resolveBypassLocally": true,`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			routing := routingOf([]byte(awgClientJSON(
				`"config_version": 0,`, `"config_version": 0,`+test.fields,
			)))

			if routing.LocalNames != test.want {
				t.Errorf("local names %v, want %v", routing.LocalNames, test.want)
			}
			if got := routing.upstream().Zones.Owns("nas.lan"); got != test.want {
				t.Errorf("nas.lan owned by the network: %v, want %v", got, test.want)
			}
		})
	}
}

func TestTheReverseZonesLeaveTheSessionsPrivateResolverInTheTunnel(t *testing.T) {
	routing := routingOf([]byte(awgClientJSON(
		`"dns1": "1.1.1.1",`, `"dns1": "172.29.172.254",`,
		`"config_version": 0,`, `"config_version": 0, "bypassLocalNetwork": true,`,
	)))
	zones := routing.upstream().Zones

	if !zones.Owns("5.1.168.192.in-addr.arpa") {
		t.Error("an address of the local network was not asked on it")
	}
	if zones.Owns("254.172.29.172.in-addr.arpa") {
		t.Error("the session's own resolver was asked on the local network")
	}
}

func TestTheConnectedOnlyNetworksAreReadWhereTheLocalNetworksAreListed(t *testing.T) {
	narrowed := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	for _, test := range []struct {
		name   string
		fields string
		want   []netip.Prefix
	}{
		{"an excluding list", `"bypassLocalNetwork": true, "splitTunnelType": 2, "splitTunnelSites": ["169.254.0.0/16"],`, narrowed},
		{"no list", `"bypassLocalNetwork": true, "splitTunnelType": 0,`, narrowed},
		{"an including list", `"bypassLocalNetwork": true, "splitTunnelType": 1, "splitTunnelSites": ["198.51.100.0/24"],`, nil},
		{"the bypass off", `"splitTunnelType": 2, "splitTunnelSites": ["198.51.100.0/24"],`, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := strings.Replace(
				awgClientJSON(),
				`"config_version": 0,`,
				`"config_version": 0, `+test.fields+` "connectedLocalNetworks": ["192.168.0.0/16"],`,
				1,
			)
			routing := routingOf([]byte(document))
			if !slices.Equal(routing.ConnectedLocalNetworks, test.want) {
				t.Errorf("connected-only networks = %v, want %v", routing.ConnectedLocalNetworks, test.want)
			}
			if slices.Contains(routing.BypassPrefixes, narrowed[0]) {
				t.Errorf("bypass = %v, want the connected-only network out of it", routing.BypassPrefixes)
			}
		})
	}
}

func TestANetworkBehindAGatewayIsReadAmongTheLocalNetworksWhereTheyAreListed(t *testing.T) {
	routes := `"localNetworkRoutes": [
		{"network": "10.50.0.0/16", "gateway": "192.168.10.1"},
		{"network": "10.60.0.0/16", "gateway": "10.60.0.1"},
		{"network": "10.70.0.0/16", "gateway": "fd00::1"},
		{"network": "10.80.0.0/16", "gateway": "192.168.10.1"},
		{"network": "nonsense", "gateway": "192.168.10.1"}
	],`
	local := `"localNetworks": ["10.50.0.0/16", "10.60.0.0/16", "10.70.0.0/16", "192.168.0.0/16"],`
	want := []route.LocalRoute{{Network: netip.MustParsePrefix("10.50.0.0/16"), Gateway: netip.MustParseAddr("192.168.10.1")}}
	for _, test := range []struct {
		name   string
		fields string
		want   []route.LocalRoute
	}{
		{"an excluding list", `"bypassLocalNetwork": true, "splitTunnelType": 2, "splitTunnelSites": ["192.168.0.0/16"], ` + local, want},
		{"no list", `"bypassLocalNetwork": true, "splitTunnelType": 0, ` + local, want},
		{"an including list", `"bypassLocalNetwork": true, "splitTunnelType": 1, "splitTunnelSites": ["198.51.100.0/24"], ` + local, nil},
		{"the bypass off", `"splitTunnelType": 2, "splitTunnelSites": ["198.51.100.0/24"], ` + local, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := strings.Replace(
				awgClientJSON(),
				`"config_version": 0,`,
				`"config_version": 0, `+test.fields+routes,
				1,
			)
			routing := routingOf([]byte(document))
			if !slices.Equal(routing.LocalRoutes, test.want) {
				t.Errorf("local routes = %v, want %v", routing.LocalRoutes, test.want)
			}
			if slices.Contains(routing.BypassPrefixes, want[0].Network) {
				t.Errorf("bypass = %v, want the network out of the fixed set", routing.BypassPrefixes)
			}
		})
	}
}

func TestRoutesAreNotTakenOverWithoutABypass(t *testing.T) {
	routing := routingOf([]byte(withNames("bypass", rule("zone", "ru", "tunnel"))))

	if routing.OwnsRoutes() || len(routing.TunnelPrefixes) != 0 {
		t.Fatalf("the routes were taken over for nothing: %+v", routing.TunnelPrefixes)
	}
}

func TestTheListenAddressIsTheTunnelAddress(t *testing.T) {
	routing := routingOf([]byte(withNames("tunnel", rule("zone", "ru", "bypass"))))

	if routing.Listen != netip.MustParseAddr("10.8.1.2") {
		t.Errorf("listen = %v, want the client address", routing.Listen)
	}
}

func TestATwoStackClientAddressIsStillReadAsAnAddress(t *testing.T) {
	for _, clientIP := range []string{
		"10.8.1.2, fd42::2",
		"10.8.1.2/32, fd42::2/128",
		"10.8.1.2/32,fd42::2/128",
	} {
		document := strings.Replace(
			withNames("tunnel", rule("zone", "ru", "bypass")),
			`"client_ip": "10.8.1.2",`,
			`"client_ip": "`+clientIP+`",`,
			1,
		)
		routing := routingOf([]byte(document))

		if routing.Listen != netip.MustParseAddr("10.8.1.2") {
			t.Errorf("client_ip %q gave listen %v, want 10.8.1.2", clientIP, routing.Listen)
		}
		if !routing.OwnsRoutes() {
			t.Errorf("client_ip %q left the routes with the tunnel", clientIP)
		}
	}
}

func TestAConfigWithoutTheSecondFamilyTakesTheRoutesOver(t *testing.T) {
	document := awgClientJSON(`["0.0.0.0/0", "::/0"]`, `["0.0.0.0/0"]`)
	routing := routingOf([]byte(document))

	if !routing.BypassIpv6 {
		t.Fatal("a config claiming only IPv4 was not read as leaving IPv6 out")
	}
	if !routing.OwnsRoutes() {
		t.Fatal("IPv6 was left past the tunnel and the tunnel kept the routes")
	}
	if got := tableLine(t, document); got != "off" {
		t.Fatalf("Table = %q, want off", got)
	}
}

func TestTheFamilyLeftOutIsPermittedByTheKillSwitch(t *testing.T) {
	routing := routingOf([]byte(
		awgClientJSON(`["0.0.0.0/0", "::/0"]`, `["0.0.0.0/0"]`),
	))

	wanted := netip.MustParsePrefix("::/0")
	for _, prefix := range routing.BypassPrefixes {
		if prefix == wanted {
			return
		}
	}
	t.Fatalf("::/0 is not among the permitted prefixes %v", routing.BypassPrefixes)
}

func TestAConfigCarryingBothFamiliesLeavesTheRoutesAlone(t *testing.T) {
	routing := routingOf([]byte(awgClientJSON()))

	if routing.BypassIpv6 {
		t.Fatal("a config claiming both families was read as leaving IPv6 out")
	}
	if got := tableLine(t, awgClientJSON()); got != "" {
		t.Fatalf("Table = %q, want no line at all", got)
	}
}

func TestOnlyAnAddressOfIPv6MakesTheTunnelCarryIt(t *testing.T) {
	for clientIP, want := range map[string]bool{
		"10.8.1.2":                    true,
		"10.8.1.2/32, fd42::2/128":    false,
		"fd42::2/128":                 false,
		"10.8.1.2/32,":                true,
		"10.8.1.2/32, ::ffff:1.2.3.4": true,
	} {
		document := strings.Replace(
			awgClientJSON(`["0.0.0.0/0", "::/0"]`, `["0.0.0.0/0"]`),
			`"client_ip": "10.8.1.2",`, `"client_ip": "`+clientIP+`",`, 1,
		)
		if got := routingOf([]byte(document)).upstream().OnlyIPv4; got != want {
			t.Errorf("client_ip %q: IPv4 alone %v, want %v", clientIP, got, want)
		}
	}
}

func TestAnIncludeListIsNotAFamilyLeftOut(t *testing.T) {
	routing := routingOf([]byte(
		awgClientJSON(`["0.0.0.0/0", "::/0"]`, `["10.0.0.0/8"]`),
	))

	if routing.BypassIpv6 {
		t.Fatal("a config naming its own addresses was read as leaving IPv6 out")
	}
}

// withResolverRules puts resolver rules into a client config.
func withResolverRules(rules ...string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "resolverRules": [`+strings.Join(rules, ", ")+`],`,
		1,
	)
}

func resolverRule(kind, value, resolver string) string {
	return `{"kind": "` + kind + `", "value": "` + value +
		`", "resolver": "` + resolver + `"}`
}

func dnsLineOf(t *testing.T, document string) string {
	t.Helper()
	config, err := WgQuickFromClientJSON([]byte(document))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, line := range strings.Split(config, "\n") {
		if strings.HasPrefix(line, "DNS = ") {
			return strings.TrimPrefix(line, "DNS = ")
		}
	}
	return ""
}

func TestAResolverRuleRaisesTheResolverAndNothingElse(t *testing.T) {
	document := withResolverRules(resolverRule("zone", "corp.example", "10.0.0.53"))
	routing := routingOf([]byte(document))

	if !routing.NeedsResolver() {
		t.Fatal("a rule naming a resolver did not ask for one")
	}
	if routing.RoutesNames() {
		t.Error("a session with no rule about traffic claimed to route names")
	}
	if routing.OwnsRoutes() {
		t.Error("a session with no bypass took the routes over")
	}
	if got := tableLine(t, document); got != "" {
		t.Errorf("Table = %q, want no line at all", got)
	}
	if got := dnsLineOf(t, document); !strings.HasPrefix(got, "10.8.1.2") {
		t.Errorf("DNS = %q, want the address of the adapter first", got)
	}
}

func TestARuleAskingTheNetworkTakesTheRoutesOver(t *testing.T) {
	document := withResolverRules(resolverRule("zone", "corp.example", "network"))
	routing := routingOf([]byte(document))

	if !routing.NeedsResolver() || !routing.OwnsRoutes() {
		t.Fatalf("resolver %v, own routes %v, want both: the tunnel's own filters would drop the question",
			routing.NeedsResolver(), routing.OwnsRoutes())
	}
	if resolver, matched := routing.upstream().Rules.Match("git.corp.example"); !matched || resolver.IsValid() {
		t.Errorf("matched %v at %v, want the network's own resolver", matched, resolver)
	}
}

// withRecords puts the names a profile answers itself into a client config.
func withRecords(records, beside string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,`+beside+`
		 "dnsRecords": [`+records+`],`,
		1,
	)
}

func TestARecordRaisesTheResolverAndNothingElse(t *testing.T) {
	const record = `{"name": "api.stand.example", "ipv4": "192.0.2.40"}`
	document := withRecords(record, "")
	routing := routingOf([]byte(document))

	if !routing.NeedsResolver() {
		t.Fatal("a name of one's own did not ask for a resolver")
	}
	if _, found := routing.upstream().Records.Named("api.stand.example", dnsmessage.TypeA); !found {
		t.Error("the resolver was not given the record")
	}
	if routing.RoutesNames() || routing.OwnsRoutes() {
		t.Error("a session with no rule about traffic took the routes over")
	}
	if got := dnsLineOf(t, document); got != "10.8.1.2" {
		t.Errorf("DNS = %q, want the address of the adapter", got)
	}

	for name, document := range map[string]string{
		"a record with no address":    withRecords(`{"name": "api.stand.example"}`, ""),
		"the resolvers of the system": withRecords(record, `"systemDns": true,`),
	} {
		if routing := routingOf([]byte(document)); !routing.Records.Empty() || routing.NeedsResolver() {
			t.Errorf("%s: a resolver was raised for it", name)
		}
	}
}

func TestASessionWithNoNamesAtAllRaisesNothing(t *testing.T) {
	document := awgClientJSON()
	routing := routingOf([]byte(document))

	if routing.NeedsResolver() || routing.RoutesNames() {
		t.Fatalf("a plain config asked for a resolver: %+v", routing)
	}
	if got := dnsLineOf(t, document); got != "1.1.1.1, 1.0.0.1" {
		t.Errorf("DNS = %q, want the servers of the config alone", got)
	}
}

func TestTheLocalResolverSwitchIsRead(t *testing.T) {
	document := strings.Replace(
		withNames("tunnel", rule("zone", "ru", "bypass")),
		`"config_version": 0,`,
		`"config_version": 0,
		 "resolveBypassLocally": true,`,
		1,
	)
	if !routingOf([]byte(document)).LocalResolver {
		t.Error("the switch was written and not read")
	}

	plain := withNames("tunnel", rule("zone", "ru", "bypass"))
	if routingOf([]byte(plain)).LocalResolver {
		t.Error("a config without the key was read as asking for it")
	}
}

func TestAResolverRuleWithoutAnAddressIsDropped(t *testing.T) {
	routing := routingOf([]byte(withResolverRules(
		resolverRule("zone", "corp.example", "dns.corp.example"),
		resolverRule("domain", "bank.example", "10.0.0.53"),
	)))

	if len(routing.ResolverRules.List) != 1 {
		t.Fatalf("kept %d rules, want the one with an address", len(routing.ResolverRules.List))
	}
	if routing.ResolverRules.List[0].Value != "bank.example" {
		t.Fatalf("kept %q", routing.ResolverRules.List[0].Value)
	}
}

// withTransport puts the DNS transport into a client config beside its servers.
func withTransport(transport string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "dnsTransport": "`+transport+`",`,
		1,
	)
}

func TestAnEncryptedTransportRaisesTheResolverAndNothingElse(t *testing.T) {
	document := withTransport("https")
	routing := routingOf([]byte(document))

	if !routing.NeedsResolver() {
		t.Fatal("an encrypted transport did not ask for a resolver")
	}
	if routing.RoutesNames() {
		t.Error("a session with no rule about traffic claimed to route names")
	}
	if routing.OwnsRoutes() {
		t.Error("a session with no bypass took the routes over")
	}
	if got := tableLine(t, document); got != "" {
		t.Errorf("Table = %q, want no line at all", got)
	}
}

func TestUnderAnEncryptedTransportTheLineIsTheResolverAlone(t *testing.T) {
	if got := dnsLineOf(t, withTransport("tls")); got != "10.8.1.2" {
		t.Errorf("DNS = %q, want the address of the adapter and nothing else", got)
	}
}

func TestUnderTheOpenTransportTheLineIsUnchanged(t *testing.T) {
	if got := dnsLineOf(t, withTransport("plain")); got != "1.1.1.1, 1.0.0.1" {
		t.Errorf("DNS = %q, want the servers of the config", got)
	}
}

func TestUnderAnEncryptedTransportOnlyTheResolverIsPermitted(t *testing.T) {
	routing := routingOf([]byte(withTransport("quic")))

	resolvers := routing.Resolvers()
	if len(resolvers) != 1 || resolvers[0].String() != "10.8.1.2" {
		t.Errorf("permitted %v, want the address of the adapter alone", resolvers)
	}
	upstream := routing.EncryptedUpstream()
	if len(upstream) != 2 || upstream[0].String() != "1.1.1.1" {
		t.Errorf("upstream %v, want both servers of the config", upstream)
	}
	if open := routingOf([]byte(withTransport("plain"))); len(open.EncryptedUpstream()) != 0 {
		t.Error("the open transport asked for a permit on the encrypted ports")
	}
}

func TestUnderTheOpenTransportRulesLeaveTheResolverAlone(t *testing.T) {
	document := withNames("tunnel", rule("zone", "ru", "bypass"))

	if got := dnsLineOf(t, document); got != "10.8.1.2" {
		t.Errorf("DNS = %q, want the address of the adapter and nothing else", got)
	}
	resolvers := routingOf([]byte(document)).Resolvers()
	if len(resolvers) != 1 || resolvers[0].String() != "10.8.1.2" {
		t.Errorf("permitted %v, want the address of the adapter alone", resolvers)
	}
}

func TestAnUnknownTransportIsNotTheOpenOne(t *testing.T) {
	routing := routingOf([]byte(withTransport("carrier-pigeon")))

	if !routing.Transport.Encrypted() {
		t.Fatal("an unknown transport was read as the open one")
	}
	if !routing.NeedsResolver() {
		t.Error("an unknown transport did not ask for a resolver to refuse it")
	}
	if got := SessionTransport([]byte(withTransport("carrier-pigeon"))); got != "carrier-pigeon" {
		t.Errorf("the snapshot says %q, want the word that was asked for", got)
	}
}

func TestAConfigWithoutTheTransportKeyIsPlain(t *testing.T) {
	if got := SessionTransport([]byte(awgClientJSON())); got != "plain" {
		t.Errorf("the snapshot says %q, want plain", got)
	}
}

func TestACountryPastTheTunnelTakesTheRoutesOver(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	document := withNames("tunnel", rule("geoip", "ru", "bypass"))

	if got := tableLine(t, document); got != "off" {
		t.Fatalf("Table = %q, want off", got)
	}
	routing := routingOf([]byte(document))
	if !routing.OwnsRoutes() {
		t.Fatal("a country rule did not take the routes over")
	}
	if len(routing.Countries) != 1 || routing.Countries[0].Code != "ru" {
		t.Fatalf("countries = %v", routing.Countries)
	}
	if routing.Countries[0].Direction != geoip.PastTunnel {
		t.Fatal("the country was read as going into the tunnel")
	}
}

// TestMain points the country table away from the machine's: a test naming a
// country brings its own, or its plan fails.
func TestMain(m *testing.M) {
	geoipTablePath = func(string) string {
		return filepath.Join(os.TempDir(), "verqis-tests-have-no-geoip", "geoip.dat")
	}
	ruleListPath = func(digest string) string {
		return filepath.Join(os.TempDir(), "verqis-tests-have-no-rule-lists", digest+".list")
	}
	os.Exit(m.Run())
}

// routingOf is the plan of a document whose countries, if any, the table holds.
func routingOf(raw []byte) NameRouting { return must(routingFrom(raw)) }

func routingFrom(raw []byte) (NameRouting, error) {
	document, _ := jsondoc.Decode(raw)
	return routingWithCountriesOf(document)
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// geoipTable points the session at a small table written with the core's own types.
func geoipTable(t *testing.T, countries map[string][]string) {
	t.Helper()
	path := geoiptest.Table(t, countries)
	previous := geoipTablePath
	geoipTablePath = func(string) string { return path }
	t.Cleanup(func() { geoipTablePath = previous })
}

// geositeTable points the session at a small table of categories.
func geositeTable(t *testing.T, categories map[string][]geotabletest.Domain) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "geosite.dat")
	if err := os.WriteFile(path, geotabletest.Sites(categories), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := geositeTablePath
	geositeTablePath = func(string) string { return path }
	t.Cleanup(func() { geositeTablePath = previous })
}

func TestACategoryRoutesTheNamesNoOtherRuleDoes(t *testing.T) {
	geositeTable(t, map[string][]geotabletest.Domain{"VIDEO": {{Type: 2, Value: "video.example"}}})

	routing := routingOf([]byte(withNames("tunnel",
		rule("geosite", "video", "bypass"), rule("zone", "own.video.example", "tunnel"))))

	if !routing.NeedsResolver() || !routing.OwnsRoutes() {
		t.Fatalf("resolver %v, own routes %v, want both", routing.NeedsResolver(), routing.OwnsRoutes())
	}
	for name, want := range map[string]dnsroute.Direction{
		"www.video.example":   dnsroute.DirectionBypass,
		"a.own.video.example": dnsroute.DirectionTunnel,
		"www.example.com":     dnsroute.DirectionTunnel,
	} {
		if got, _ := routing.Rules.Match(name); got != want {
			t.Errorf("%s goes %s, want %s", name, got, want)
		}
	}
}

func TestACategoryWithoutItsTableFailsTheSession(t *testing.T) {
	previous := geositeTablePath
	missing := filepath.Join(t.TempDir(), "geosite.dat")
	geositeTablePath = func(string) string { return missing }
	t.Cleanup(func() { geositeTablePath = previous })

	_, err := routingFrom([]byte(withNames("tunnel", rule("geosite", "video", "bypass"))))
	if !errors.Is(err, ErrCategoryTable) {
		t.Errorf("failed with %v, want the category table", err)
	}
}

func TestACountryPastTheTunnelBecomesPrefixesCarriedPastIt(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16", "2a00:1148::/32"}})

	routing := routingOf([]byte(withNames("tunnel", rule("geoip", "ru", "bypass"))))

	for _, want := range []string{"5.8.0.0/16", "2a00:1148::/32"} {
		if !slices.Contains(routing.BypassPrefixes, netip.MustParsePrefix(want)) {
			t.Fatalf("%s is not carried past the tunnel: %v", want, routing.BypassPrefixes)
		}
	}
	// The tunnel keeps the default route, the bypass wins by specificity.
	if !slices.Contains(routing.TunnelPrefixes, netip.MustParsePrefix("0.0.0.0/0")) {
		t.Fatalf("the tunnel lost its default route: %v", routing.TunnelPrefixes)
	}
}

func TestPrefixesOfOneNetworkAreCutAsOne(t *testing.T) {
	parsed := func(texts ...string) []netip.Prefix {
		prefixes := make([]netip.Prefix, 0, len(texts))
		for _, text := range texts {
			prefixes = append(prefixes, netip.MustParsePrefix(text))
		}
		return prefixes
	}
	for _, test := range []struct {
		name                    string
		prefixes, cut           []netip.Prefix
		without, holes, outside []netip.Prefix
	}{
		{"one network written twice", parsed("10.0.0.0/8"), parsed("10.128.0.1/9", "10.128.0.2/9"),
			parsed("10.0.0.0/9"), parsed("10.0.0.0/9"), parsed("10.0.0.0/8")},
		{"one IPv6 network written twice", parsed("2001:db8::/32"), parsed("2001:db8:8000::1/33", "2001:db8:8000::2/33"),
			parsed("2001:db8::/33"), parsed("2001:db8::/33"), parsed("2001:db8::/32")},
		{"wholly covered", parsed("10.1.0.0/16", "192.0.2.0/24"), parsed("10.0.0.1/8"),
			parsed("192.0.2.0/24"), parsed("10.1.0.0/16", "192.0.2.0/24"), parsed("192.0.2.0/24")},
		{"wholly covered in IPv6", parsed("2001:db8:1::/48", "2a00::/16"), parsed("2001:db8::1/32"),
			parsed("2a00::/16"), parsed("2001:db8:1::/48", "2a00::/16"), parsed("2a00::/16")},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := withoutAddressesOf(test.prefixes, test.cut); !slices.Equal(got, test.without) {
				t.Errorf("without the addresses: %v, want %v", got, test.without)
			}
			if got := withHolesOf(test.prefixes, test.cut); !slices.Equal(got, test.holes) {
				t.Errorf("with the holes: %v, want %v", got, test.holes)
			}
			if got := withoutPrefixesInside(test.prefixes, test.cut); !slices.Equal(got, test.outside) {
				t.Errorf("outside: %v, want %v", got, test.outside)
			}
		})
	}
}

// A network without IPv6 strands the country's v6 ranges. Only a tunnel that
// would carry them needs them refused.
func TestAStrandedRangeIsCarriedOnlyWhereTheTunnelRoutesItsFamily(t *testing.T) {
	stranded := []netip.Prefix{netip.MustParsePrefix("2a00:1148::/32")}

	both := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	if got := overlapping(stranded, both); !slices.Equal(got, stranded) {
		t.Errorf("under a tunnel carrying IPv6 = %v, want the range", got)
	}
	v4 := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if got := overlapping(stranded, v4); len(got) != 0 {
		t.Errorf("under a tunnel without IPv6 = %v, want nothing: it reaches nothing anyway", got)
	}
}

func TestAStrandedRangeHoldingANarrowerTunnelRouteIsCarried(t *testing.T) {
	stranded := []netip.Prefix{
		netip.MustParsePrefix("2a00::/16"),
		netip.MustParsePrefix("2a01::/16"),
	}
	tunnel := []netip.Prefix{netip.MustParsePrefix("2a00:1148:1::/48")}

	got := overlapping(stranded, tunnel)
	if !slices.Equal(got, stranded[:1]) {
		t.Errorf("carried = %v, want the range holding the tunnel route alone", got)
	}
}

func TestAnExcludedAddressDoesNotPullItsCountryIntoTheTunnel(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	document := strings.Replace(
		withNames("tunnel", rule("geoip", "ru", "bypass")),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": 2,
		 "splitTunnelSites": ["5.8.1.1/32"],`,
		1,
	)
	country := netip.MustParsePrefix("5.8.0.0/16")

	routing := routingOf([]byte(document))
	for _, prefix := range routing.TunnelPrefixes {
		if country.Contains(prefix.Addr()) {
			t.Errorf("%s of the country is still routed into the tunnel", prefix)
		}
	}
	table := explained(document)
	if got := verdictOf(t, table, "", "5.8.200.1"); got.Direction != "bypass" {
		t.Errorf("the rest of the country = %+v", got)
	}
	if got := verdictOf(t, table, "", "5.9.0.1"); got.Direction != "tunnel" {
		t.Errorf("an address beside the country = %+v", got)
	}
}

func TestACountryThatAgreesWithTheDefaultLeavesTheRoutesAlone(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	document := withNames("bypass", rule("geoip", "ru", "tunnel"))

	routing := routingOf([]byte(document))
	if routing.OwnsRoutes() {
		t.Fatal("a country going into the tunnel took the routes over")
	}
	if len(routing.Countries) != 1 ||
		routing.Countries[0].Direction != geoip.IntoTunnel {
		t.Fatalf("countries = %v", routing.Countries)
	}
}

func TestCountriesAreNotNameRules(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	routing := routingOf([]byte(withNames("tunnel", rule("geoip", "ru", "bypass"))))

	if !routing.Rules.Empty() {
		t.Fatal("a country was kept among the name rules")
	}
	if routing.NeedsResolver() {
		t.Fatal("a policy of countries alone asked for a resolver")
	}
}

func TestOnlyCountryRulesBecomeCountries(t *testing.T) {
	geoipTable(t, map[string][]string{"cn": {"1.0.1.0/24"}})
	routing := routingOf([]byte(withNames(
		"tunnel",
		rule("geoip", "", "bypass"),
		rule("zone", "ru", "bypass"),
		rule("geoip", "CN", "bypass"),
	)))

	if len(routing.Countries) != 1 || routing.Countries[0].Code != "cn" {
		t.Fatalf("countries = %v", routing.Countries)
	}
}

func TestARefusedAddressBecomesAPrefixOfItsOwn(t *testing.T) {
	routing := routingOf([]byte(withNames("tunnel",
		rule("ip", "198.51.100.0/24", "block"),
		rule("ip", "203.0.113.9", "block"),
		rule("ip", "10.0.0.0/8", "bypass"),
	)))

	if !routing.Refuses() {
		t.Fatal("a policy that refuses an address said it refuses nothing")
	}
	for _, want := range []string{"198.51.100.0/24", "203.0.113.9/32"} {
		if !slices.Contains(routing.RefusedPrefixes, netip.MustParsePrefix(want)) {
			t.Errorf("%s is not refused: %v", want, routing.RefusedPrefixes)
		}
	}
	if slices.Contains(routing.RefusedPrefixes, netip.MustParsePrefix("10.0.0.0/8")) {
		t.Error("a rule pointing past the tunnel was refused instead")
	}
}

func TestARefusedCountryBecomesRefusedPrefixesWithoutOwningTheRoutes(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16", "2a00:1148::/32"}})

	routing := routingOf([]byte(withNames("tunnel", rule("geoip", "ru", "block"))))

	if routing.OwnsRoutes() {
		t.Error("a refused country took the routes over")
	}
	if !routing.Refuses() {
		t.Fatal("a refused country refused nothing")
	}
	for _, want := range []string{"5.8.0.0/16", "2a00:1148::/32"} {
		if !slices.Contains(routing.RefusedPrefixes, netip.MustParsePrefix(want)) {
			t.Errorf("%s is not refused: %v", want, routing.RefusedPrefixes)
		}
	}
	if len(routing.TunnelPrefixes) != 0 || len(routing.BypassPrefixes) != 0 {
		t.Errorf("a refused country was routed: %v and %v",
			routing.TunnelPrefixes, routing.BypassPrefixes)
	}
}

// A provider's table carries its own ranges for a code, and a rule naming it
// takes them rather than the device's.
func TestACountryIsReadFromTheTableItsRuleNames(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	paths := map[string]string{
		"":     geoiptest.Table(t, map[string][]string{"ru": {"5.8.0.0/16"}}),
		digest: geoiptest.Table(t, map[string][]string{"ru": {"77.88.0.0/16"}}),
	}
	previous := geoipTablePath
	geoipTablePath = func(table string) string { return paths[table] }
	t.Cleanup(func() { geoipTablePath = previous })

	routing := routingOf([]byte(withNames("tunnel",
		rule("geoip", "ru", "bypass"),
		`{"kind": "geoip", "value": "ru", "direction": "block", "table": "`+digest+`"}`,
	)))

	if !slices.Equal(routing.BypassPrefixes, []netip.Prefix{netip.MustParsePrefix("5.8.0.0/16")}) {
		t.Errorf("past the tunnel = %v, want the device's ru", routing.BypassPrefixes)
	}
	if !slices.Equal(routing.RefusedPrefixes, []netip.Prefix{netip.MustParsePrefix("77.88.0.0/16")}) {
		t.Errorf("refused = %v, want the provider's ru", routing.RefusedPrefixes)
	}
}

func unreadableGeoipTable(t *testing.T, contents []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if contents != nil {
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	previous := geoipTablePath
	geoipTablePath = func(string) string { return path }
	t.Cleanup(func() { geoipTablePath = previous })
}

func TestACountryWhoseTableIsUnreadableFailsThePlan(t *testing.T) {
	for _, test := range []struct {
		name     string
		contents []byte
	}{
		{"the table is missing", nil},
		{"the table is damaged", []byte{0xff, 0xff, 0xff}},
	} {
		for _, direction := range []string{"block", "bypass"} {
			t.Run(test.name+", "+direction, func(t *testing.T) {
				unreadableGeoipTable(t, test.contents)

				_, err := routingFrom([]byte(withNames("tunnel", rule("geoip", "ru", direction))))

				if !errors.Is(err, ErrCountryTable) {
					t.Errorf("err = %v, want %v", err, ErrCountryTable)
				}
			})
		}
	}
}

func TestASessionWhoseCountryTableIsUnreadableDoesNotStart(t *testing.T) {
	unreadableGeoipTable(t, nil)
	controller := &Controller{state: StateDisconnected}

	err := controller.Start(context.Background(), []byte(withNames("tunnel", rule("geoip", "ru", "block"))))

	if !errors.Is(err, ErrCountryTable) {
		t.Errorf("Start() = %v, want %v", err, ErrCountryTable)
	}
	if controller.state != StateDisconnected {
		t.Errorf("the session went %s", controller.state)
	}
}

func TestALiveChangeWhoseCountryTableIsUnreadableKeepsTheRunningPlan(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	running := routingOf([]byte(withNames("tunnel", rule("geoip", "ru", "block"))))
	controller := &Controller{state: StateConnected, generation: 1, routing: running}
	unreadableGeoipTable(t, nil)

	taken, err := applied(controller.reconfigure(
		context.Background(),
		[]byte(withNames("tunnel", rule("geoip", "ru", "block"), rule("geoip", "cn", "block"))),
		liveChange{rules: true},
	))

	if taken || !errors.Is(err, ErrCountryTable) {
		t.Errorf("reconfigure() = %v, %v; want false, %v", taken, err, ErrCountryTable)
	}
	if !slices.Equal(controller.routing.RefusedPrefixes, running.RefusedPrefixes) {
		t.Errorf("the session refuses %v, want %v",
			controller.routing.RefusedPrefixes, running.RefusedPrefixes)
	}
}

func TestARefusedNameOpensTheSetOnlyWhereNamesAreResolved(t *testing.T) {
	routing := routingOf([]byte(withNames("tunnel",
		rule("zone", "ads.example", "block"),
	)))
	if !routing.Refuses() {
		t.Error("a refused name opened no set to refuse it with")
	}

	unresolved := routing
	unresolved.Upstream = nil
	if unresolved.Refuses() {
		t.Error("a refused name opened a set nothing could ever add to")
	}
}

func TestARefusingDefaultIsNotOne(t *testing.T) {
	routing := routingOf([]byte(withNames("block",
		rule("zone", "example.com", "tunnel"),
	)))
	if routing.Rules.Default != dnsroute.DirectionTunnel {
		t.Errorf("default = %s, want tunnel", routing.Rules.Default)
	}
}

func TestThePrivateResolverKeptInTheTunnelIsOneThePeerAccepts(t *testing.T) {
	document := strings.Replace(
		strings.Replace(awgClientJSON(), `"dns1": "1.1.1.1",`, `"dns1": "172.29.172.254",`, 1),
		`"config_version": 0,`,
		`"config_version": 0,
		 "bypassLocalNetwork": true,
		 "splitTunnelType": 2,
		 "splitTunnelSites": ["172.16.0.0/12", "192.168.0.0/16"],`,
		1,
	)

	if !contains(parseAll(t, allowedLine(t, document)), netip.MustParseAddr("172.29.172.254")) {
		t.Fatalf("the resolver is routed into a peer that does not accept it: %s",
			allowedLine(t, document))
	}
}

func includingOnly(document string, sites string) string {
	return strings.Replace(
		document,
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": 1,
		 "splitTunnelSites": [`+sites+`],`,
		1,
	)
}

func TestACountryIntoTheTunnelIsCarriedUnderAnIncludingList(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	document := includingOnly(
		withNames("bypass", rule("geoip", "ru", "tunnel")),
		`"198.51.100.0/24"`,
	)

	routing := routingOf([]byte(document))
	if !routing.OwnsRoutes() {
		t.Fatal("the routes stayed with the tunnel service, which lays none for a country")
	}
	for _, want := range []string{"5.8.0.0/16", "198.51.100.0/24"} {
		if !slices.Contains(routing.TunnelPrefixes, netip.MustParsePrefix(want)) {
			t.Errorf("%s is not routed into the tunnel: %v", want, routing.TunnelPrefixes)
		}
	}
	if slices.Contains(routing.TunnelPrefixes, netip.MustParsePrefix("0.0.0.0/0")) {
		t.Error("everything else was routed into the tunnel as well")
	}
	if !contains(parseAll(t, allowedLine(t, document)), netip.MustParseAddr("5.8.0.1")) {
		t.Error("the peer does not accept the country it is routed")
	}
}

func TestANameIntoTheTunnelReachesThePeerUnderAnIncludingList(t *testing.T) {
	document := includingOnly(
		withNames("bypass", rule("zone", "example.com", "tunnel")),
		`"198.51.100.0/24"`,
	)

	routing := routingOf([]byte(document))
	if !routing.OwnsRoutes() {
		t.Fatal("the routes stayed with the tunnel service")
	}
	if slices.Contains(routing.TunnelPrefixes, netip.MustParsePrefix("0.0.0.0/0")) {
		t.Error("everything else was routed into the tunnel as well")
	}
	if !contains(parseAll(t, allowedLine(t, document)), netip.MustParseAddr("192.0.2.1")) {
		t.Errorf("the peer refuses what a name resolves to: %s", allowedLine(t, document))
	}
}

// withSystemDNS adds the switch to a config that may carry more.
func withSystemDNS(document string) string {
	return strings.Replace(
		document,
		`"config_version": 0,`,
		`"config_version": 0,
		 "systemDns": true,`,
		1,
	)
}

func TestSystemDNSLeavesTheAdapterWithoutAResolver(t *testing.T) {
	if got := dnsLineOf(t, withSystemDNS(awgClientJSON())); got != "" {
		t.Errorf("DNS = %q, want no line at all", got)
	}
}

// Its resolvers must leave past the tunnel, and the tunnel's own blockAll would
// refuse them.
func TestSystemDNSTakesTheRoutesOver(t *testing.T) {
	document := withSystemDNS(awgClientJSON())

	if got := tableLine(t, document); got != "off" {
		t.Errorf("Table = %q, want off", got)
	}
	if !routingOf([]byte(document)).GuardsNames() {
		t.Error("the DNS guard was not asked for")
	}
}

func TestUnderSystemDNSNameRulesRest(t *testing.T) {
	routing := routingOf([]byte(withSystemDNS(
		withNames("tunnel", rule("zone", "ru", "bypass")),
	)))

	if routing.RoutesNames() || routing.NeedsResolver() {
		t.Error("a name rule raised the resolver under the network's DNS")
	}
	if len(routing.Resolvers()) != 0 {
		t.Errorf("the guard was handed the config's servers: %v", routing.Resolvers())
	}
}

func TestUnderSystemDNSAnEncryptedTransportIsDropped(t *testing.T) {
	routing := routingOf([]byte(withSystemDNS(withTransport("https"))))

	if routing.Transport.Encrypted() || routing.NeedsResolver() {
		t.Error("the encrypted transport still raised the resolver")
	}
}

// A refused address is a filter, not a name: it needs no resolver.
func TestUnderSystemDNSARefusedAddressStillActs(t *testing.T) {
	routing := routingOf([]byte(withSystemDNS(
		withNames("tunnel", rule("ip", "203.0.113.0/24", "block")),
	)))

	if !routing.Refuses() {
		t.Error("the refused address was dropped with the names")
	}
}

func TestAProxySessionKeepsTheConfigsResolvers(t *testing.T) {
	document := withSystemDNS(strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "proxy": {"mode": "local", "port": 1080},`,
		1,
	))

	if got := dnsLineOf(t, document); got != "1.1.1.1, 1.0.0.1" {
		t.Errorf("DNS = %q, want the servers of the config", got)
	}
}

// heldRule is a refusal held to [network] and [ports], either empty to leave it out.
func heldRule(kind, value, direction, network, ports string) string {
	held := `{"kind": "` + kind + `", "value": "` + value + `", "direction": "` + direction + `"`
	if network != "" {
		held += `, "network": "` + network + `"`
	}
	if ports != "" {
		held += `, "ports": "` + ports + `"`
	}
	return held + "}"
}

var quicFlows = flowcond.Condition{Protocol: flowcond.UDP, Ports: "443"}

func TestARuleWhoseConditionDoesNotReadIsDroppedWhole(t *testing.T) {
	document := withNames("tunnel",
		heldRule("zone", "youtube.com", "block", "quic", ""),
		heldRule("ip", "198.51.100.0/24", "block", "udp", "443-"),
		heldRule("geoip", "ru", "block", "", "0"),
		rule("ip", "203.0.113.0/24", "block"),
	)
	decoded, _ := jsondoc.Decode([]byte(document))

	rules, dropped := readRules(decoded["domainRules"])

	if len(rules) != 1 || rules[0].Value != "203.0.113.0/24" {
		t.Errorf("kept %v, want the plain refusal alone", rules)
	}
	if len(dropped) != 3 {
		t.Fatalf("%d reasons, want one per dropped rule", len(dropped))
	}
	for _, reason := range dropped {
		for _, value := range []string{"youtube.com", "198.51.100.0"} {
			if strings.Contains(reason.Error(), value) {
				t.Errorf("the reason %q names the rule's value", reason)
			}
		}
	}
	routing := routingOf([]byte(document))
	if len(routing.HeldRefusals) != 0 || routing.Rules.AnyHeld() {
		t.Errorf("a dropped rule was held: %v", routing.HeldRefusals)
	}
}

func TestAHeldRuleThatDoesNotRefuseIsDroppedRatherThanWidened(t *testing.T) {
	routing := routingOf([]byte(withNames("tunnel",
		heldRule("ip", "198.51.100.0/24", "bypass", "udp", "443"),
		heldRule("zone", "youtube.com", "tunnel", "tcp", ""),
		heldRule("geoip", "ru", "bypass", "udp", ""),
	)))

	if routing.OwnsRoutes() || routing.SplitSites || len(routing.BypassPrefixes) != 0 {
		t.Errorf("a held route was laid: %+v", routing)
	}
	if len(routing.Countries) != 0 || len(routing.HeldCountries) != 0 || !routing.Rules.Empty() {
		t.Errorf("a held route was kept: %v, %v, %v", routing.Countries, routing.HeldCountries, routing.Rules.List)
	}
}

// storedRuleList writes the list of [names] and [zones] where the session reads lists, and answers its digest.
func storedRuleList(t *testing.T, names, zones []string) string {
	t.Helper()
	data := rulelist.Encode(names, zones)
	digest := rulelist.Digest(data)
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, digest+".list"), data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	previous := ruleListPath
	ruleListPath = func(wanted string) string { return filepath.Join(directory, wanted+".list") }
	t.Cleanup(func() { ruleListPath = previous })
	return digest
}

func TestAListRuleRoutesTheNamesItsStoredFileHolds(t *testing.T) {
	digest := storedRuleList(t, []string{"video.example"}, []string{"cdn.example"})

	routing := routingOf([]byte(withNames("bypass",
		rule("zone", "example", "block"),
		rule("list", digest, "tunnel"),
	)))

	for name, want := range map[string]dnsroute.Direction{
		"video.example":   dnsroute.DirectionTunnel,
		"img.cdn.example": dnsroute.DirectionTunnel,
		"www.example":     dnsroute.DirectionBlock,
	} {
		if got, _ := routing.Rules.Match(name); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	if !routing.RoutesNames() || !routing.Rules.AnyTunnel() {
		t.Errorf("a list into the tunnel left the names unrouted: %+v", routing.Rules.List)
	}
}

func TestAListRuleTheStoreDoesNotHoldWholeFailsThePlan(t *testing.T) {
	rulelist.ResetCache()
	stored := storedRuleList(t, []string{"video.example"}, nil)
	missing := rulelist.Digest(rulelist.Encode([]string{"music.example"}, nil))
	directory := filepath.Dir(ruleListPath(stored))
	if err := os.Rename(filepath.Join(directory, stored+".list"), filepath.Join(directory, missing+".list")); err != nil {
		t.Fatal(err)
	}

	for name, digest := range map[string]string{
		"not stored":          stored,
		"another list's file": missing,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := routingFrom([]byte(withNames("bypass", rule("list", digest, "tunnel"))))
			if !errors.Is(err, ErrRuleList) {
				t.Fatalf("plan = %v, want ErrRuleList", err)
			}
		})
	}
	previous := ruleListPath
	ruleListPath = func(string) string { return "" }
	t.Cleanup(func() { ruleListPath = previous })
	if _, err := routingFrom([]byte(withNames("bypass", rule("list", "../geo", "tunnel")))); !errors.Is(err, ErrRuleList) {
		t.Fatalf("a malformed digest = %v, want ErrRuleList", err)
	}
}

func TestAListRuleHeldToAProtocolOrPortsIsDropped(t *testing.T) {
	digest := storedRuleList(t, []string{"video.example"}, nil)
	decoded, _ := jsondoc.Decode([]byte(withNames("bypass", heldRule("list", digest, "block", "udp", "443"))))

	rules, dropped := readRules(decoded["domainRules"])

	if len(rules) != 0 || len(dropped) != 1 {
		t.Fatalf("kept %v, dropped %v", rules, dropped)
	}
	if strings.Contains(dropped[0].Error(), digest) {
		t.Errorf("the reason %q names the list", dropped[0])
	}
}

func TestAHeldAddressIsRefusedForItsFlowsAlone(t *testing.T) {
	routing := routingOf([]byte(withNames("tunnel",
		heldRule("ip", "198.51.100.0/24", "block", "udp", "443"),
	)))

	if !routing.Refuses() {
		t.Fatal("a held refusal opened no refusal set")
	}
	if len(routing.RefusedPrefixes) != 0 {
		t.Errorf("the address is refused whole: %v", routing.RefusedPrefixes)
	}
	want := []flowcond.Refusal{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), When: quicFlows}}
	if !slices.Equal(routing.HeldRefusals, want) {
		t.Errorf("held = %v, want %v", routing.HeldRefusals, want)
	}
}

// The most specific value decides, and only at an equal value does the held rule beat a plain one.
func TestAHeldAddressGivesUpWhatANarrowerPlainRuleDecides(t *testing.T) {
	routing := routingOf([]byte(withNames("tunnel",
		heldRule("ip", "5.0.0.0/8", "block", "udp", "443"),
		rule("ip", "5.8.0.0/16", "bypass"),
		rule("ip", "5.0.0.0/8", "bypass"),
		rule("ip", "0.0.0.0/1", "tunnel"),
		heldRule("ip", "5.9.0.0/16", "block", "tcp", "80"),
	)))

	held := map[flowcond.Condition][]netip.Prefix{}
	for _, refusal := range routing.HeldRefusals {
		held[refusal.When] = append(held[refusal.When], refusal.Prefix)
	}
	for _, address := range []string{"5.1.0.1", "5.9.0.1", "5.255.0.1"} {
		if !contains(held[quicFlows], netip.MustParseAddr(address)) {
			t.Errorf("%s is not held to QUIC by %v", address, held[quicFlows])
		}
	}
	if contains(held[quicFlows], netip.MustParseAddr("5.8.1.1")) {
		t.Errorf("the narrower plain subnet is held to QUIC by %v", held[quicFlows])
	}
	web := flowcond.Condition{Protocol: flowcond.TCP, Ports: "80"}
	if !slices.Equal(held[web], []netip.Prefix{netip.MustParsePrefix("5.9.0.0/16")}) {
		t.Errorf("held to the web = %v, want the narrower held subnet whole", held[web])
	}
	if len(routing.RefusedPrefixes) != 0 {
		t.Errorf("a plain route was refused: %v", routing.RefusedPrefixes)
	}
}

// A held rule decides part of its value's flows, so neither a route nor a whole refusal is cut around it.
func TestAHeldAddressCutsNoPlainRuleAround(t *testing.T) {
	document := withSplitAndRules(1, `"5.0.0.0/8"`,
		rule("ip", "5.0.0.0/8", "tunnel"),
		rule("ip", "6.0.0.0/8", "block"),
		heldRule("ip", "5.8.0.0/16", "block", "udp", "443"),
		heldRule("ip", "6.8.0.0/16", "bypass", "udp", "443"),
		heldRule("ip", "6.9.0.0/16", "block", "udp", "443"),
	)
	routing := routingOf([]byte(document))

	if !slices.Equal(routing.RefusedPrefixes, []netip.Prefix{netip.MustParsePrefix("6.0.0.0/8")}) {
		t.Errorf("refused = %v, want the plain /8 whole", routing.RefusedPrefixes)
	}
	decoded, _ := jsondoc.Decode([]byte(document))
	if sites := splitSitesOf(decoded); !slices.Equal(sites, []netip.Prefix{netip.MustParsePrefix("5.0.0.0/8")}) {
		t.Errorf("the split list is %v, want the plain /8 whole", sites)
	}
}

func TestAHeldCountryIsRefusedForItsFlowsLessTheWrittenAddresses(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16", "2a00:1148::/32"}})

	routing := routingOf([]byte(withNames("tunnel",
		rule("geoip", "ru", "bypass"),
		heldRule("geoip", "ru", "block", "udp", "443"),
		rule("ip", "5.8.1.0/24", "tunnel"),
	)))

	if !routing.Refuses() {
		t.Fatal("a held country opened no refusal set")
	}
	var held []netip.Prefix
	for _, refusal := range routing.HeldRefusals {
		if refusal.When != quicFlows {
			t.Errorf("%v is held to %v", refusal.Prefix, refusal.When)
		}
		held = append(held, refusal.Prefix)
	}
	for _, address := range []string{"5.8.2.1", "2a00:1148::1"} {
		if !contains(held, netip.MustParseAddr(address)) {
			t.Errorf("%s is not held by %v", address, held)
		}
	}
	if contains(held, netip.MustParseAddr("5.8.1.1")) {
		t.Errorf("the written subnet is held by %v", held)
	}
	if !contains(routing.BypassPrefixes, netip.MustParseAddr("5.8.2.1")) {
		t.Errorf("the plain country of the same code lost its route: %v", routing.BypassPrefixes)
	}
	if len(routing.RefusedPrefixes) != 0 {
		t.Errorf("the country is refused whole: %v", routing.RefusedPrefixes)
	}
}

func TestAHeldCountryReadsItsTableWithoutOwningTheRoutes(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})

	routing := routingOf([]byte(withNames("tunnel", heldRule("geoip", "ru", "block", "udp", "443"))))

	if routing.OwnsRoutes() {
		t.Error("a held country took the routes over")
	}
	want := []flowcond.Refusal{{Prefix: netip.MustParsePrefix("5.8.0.0/16"), When: quicFlows}}
	if !slices.Equal(routing.HeldRefusals, want) {
		t.Errorf("held = %v, want %v", routing.HeldRefusals, want)
	}
}

// Where an address goes is asked without a flow, so a held rule never answers it.
func TestTheAnswerForAnAddressLeavesAHeldRuleOut(t *testing.T) {
	geoipTable(t, map[string][]string{"ru": {"5.8.0.0/16"}})
	document := withNames("tunnel",
		heldRule("ip", "198.51.100.0/24", "block", "udp", "443"),
		heldRule("geoip", "ru", "block", "udp", "443"),
		heldRule("zone", "youtube.com", "block", "udp", "443"),
	)
	table := explained(document)

	verdicts := table.explain("www.youtube.com",
		[]netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("5.8.0.1")},
		countriesOf(table.routing.Countries))
	for _, verdict := range verdicts {
		if verdict.Direction != string(dnsroute.DirectionTunnel) || verdict.Reason != reasonDefault {
			t.Errorf("%s reads %+v, want the default", verdict.Address, verdict)
		}
	}
	policy := proxyPolicyOf([]byte(document), true, route.Physical{}).Indexed()
	if direction := policy.ForAddress(netip.MustParseAddr("198.51.100.7")); direction != dnsroute.DirectionTunnel {
		t.Errorf("the port sends the address %s, want the default", direction)
	}
	if !policy.RefusesFlow("", netip.MustParseAddr("198.51.100.7"), flowcond.UDP, 443) ||
		!policy.RefusesFlow("", netip.MustParseAddr("5.8.0.1"), flowcond.UDP, 443) ||
		!policy.RefusesFlow("www.youtube.com", netip.Addr{}, flowcond.UDP, 443) {
		t.Error("the port lets a held flow through")
	}
	if policy.RefusesFlow("", netip.MustParseAddr("198.51.100.7"), flowcond.TCP, 443) {
		t.Error("the port refuses a flow no condition holds")
	}
}

func TestListedAndHeldCountriesAreReadFromOneTable(t *testing.T) {
	path := geoiptest.Table(t, map[string][]string{"ru": {"5.8.0.0/16"}, "cn": {"1.2.4.0/24"}})
	reads := 0
	previous := geoipTablePath
	geoipTablePath = func(string) string { reads++; return path }
	t.Cleanup(func() { geoipTablePath = previous })

	routing := routingOf([]byte(withNames("tunnel",
		rule("geoip", "ru", "bypass"),
		heldRule("geoip", "cn", "block", "udp", ""),
	)))

	if reads != 1 {
		t.Errorf("the table was read %d times, want once", reads)
	}
	if !slices.Contains(routing.BypassPrefixes, netip.MustParsePrefix("5.8.0.0/16")) {
		t.Errorf("past the tunnel = %v, want the listed country", routing.BypassPrefixes)
	}
	if len(routing.HeldRefusals) != 1 || routing.HeldRefusals[0].Prefix != netip.MustParsePrefix("1.2.4.0/24") {
		t.Errorf("held refusals = %v, want the held country", routing.HeldRefusals)
	}
	if slices.Contains(routing.BypassPrefixes, netip.MustParsePrefix("1.2.4.0/24")) || len(routing.RefusedPrefixes) != 0 {
		t.Errorf("the held country leaked into a plain pile: %v, %v", routing.BypassPrefixes, routing.RefusedPrefixes)
	}
}
