package tunnel

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func allowedLine(t *testing.T, document string) string {
	t.Helper()
	config, err := WgQuickFromClientJSON([]byte(document))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, line := range strings.Split(config, "\n") {
		if strings.HasPrefix(line, "AllowedIPs = ") {
			return strings.TrimPrefix(line, "AllowedIPs = ")
		}
	}
	t.Fatalf("no AllowedIPs in:\n%s", config)
	return ""
}

func withSplit(mode int, sites string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": `+itoa(mode)+`,
		 "splitTunnelSites": [`+sites+`],`,
		1,
	)
}

func itoa(value int) string {
	return string(rune('0' + value))
}

func TestSplitTunnelingOffLeavesAllowedIPsAlone(t *testing.T) {
	if got := allowedLine(t, withSplit(0, `"198.51.100.0/24"`)); got != "0.0.0.0/0, ::/0" {
		t.Fatalf("AllowedIPs = %q, want the whole internet", got)
	}
}

func TestIncludeModeIsTheListItself(t *testing.T) {
	got := allowedLine(t, withSplit(1, `"198.51.100.0/24", "203.0.113.7/32"`))

	if got != "198.51.100.0/24, 203.0.113.7/32" {
		t.Fatalf("AllowedIPs = %q, want just the listed prefixes", got)
	}
}

func TestExcludeModeIsEverythingElse(t *testing.T) {
	got := allowedLine(t, withSplit(2, `"198.51.100.0/24"`))

	set := parseAll(t, got)
	if contains(set, netip.MustParseAddr("198.51.100.7")) {
		t.Fatalf("the excluded subnet is still inside %q", got)
	}
	for _, outside := range []string{"198.51.99.255", "198.51.101.0", "1.2.3.4", "2001:db8::1"} {
		if !contains(set, netip.MustParseAddr(outside)) {
			t.Fatalf("%s fell out of %q", outside, got)
		}
	}
}

func TestExcludeModeKeepsBothFamilies(t *testing.T) {
	got := allowedLine(t, withSplit(2, `"2001:db8::/32"`))

	set := parseAll(t, got)
	if contains(set, netip.MustParseAddr("2001:db8::1")) {
		t.Fatalf("the excluded prefix is still inside %q", got)
	}
	if !contains(set, netip.MustParseAddr("1.2.3.4")) {
		t.Fatalf("IPv4 fell out of %q", got)
	}
}

func withSplitAndRules(mode int, sites string, rules ...string) string {
	return strings.Replace(withSplit(mode, sites), `"config_version": 0,`,
		`"config_version": 0,
		 "domainRules": [`+strings.Join(rules, ", ")+`],`, 1)
}

// The client keeps a subnet with the default off the list. It takes its
// addresses back from a wider listed one all the same.
func TestASubnetWithTheDefaultTakesItsAddressesBackFromTheList(t *testing.T) {
	excluded := parseAll(t, allowedLine(t, withSplitAndRules(2, `"5.0.0.0/8"`,
		rule("ip", "5.0.0.0/8", "bypass"), rule("ip", "5.8.0.0/16", "tunnel"))))
	if !contains(excluded, netip.MustParseAddr("5.8.1.1")) || contains(excluded, netip.MustParseAddr("5.9.0.1")) {
		t.Errorf("the excluding list is %v, want the /16 back inside it", excluded)
	}

	included := allowedLine(t, withSplitAndRules(1, `"5.0.0.0/8"`,
		rule("ip", "5.0.0.0/8", "tunnel"), rule("ip", "5.8.0.0/16", "bypass")))
	want := "5.0.0.0/13, 5.9.0.0/16, 5.10.0.0/15, 5.12.0.0/14, 5.16.0.0/12, 5.32.0.0/11, 5.64.0.0/10, 5.128.0.0/9"
	if included != want {
		t.Errorf("the including list is %q, want %q", included, want)
	}
}

func TestANarrowerSubnetTakesItsAddressesBackFromARefusal(t *testing.T) {
	routing := must(routingFrom([]byte(withSplitAndRules(0, "",
		rule("ip", "5.8.0.0/16", "tunnel"), rule("ip", "5.0.0.0/8", "block"), rule("ip", "5.8.1.0/24", "block")))))

	refused := routing.RefusedPrefixes
	for _, address := range []string{"5.9.0.1", "5.8.1.1"} {
		if !contains(refused, netip.MustParseAddr(address)) {
			t.Errorf("%s is not refused by %v", address, refused)
		}
	}
	if contains(refused, netip.MustParseAddr("5.8.2.1")) {
		t.Errorf("the subnet into the tunnel is refused by %v", refused)
	}
}

func TestAnEmptyListIsNotSplitTunneling(t *testing.T) {
	if got := allowedLine(t, withSplit(1, "")); got != "0.0.0.0/0, ::/0" {
		t.Fatalf("AllowedIPs = %q, want the whole internet", got)
	}
}

func TestARowThatIsNotAPrefixDoesNotStopTheTunnel(t *testing.T) {
	got := allowedLine(t, withSplit(1, `"nonsense", "198.51.100.0/24"`))

	if got != "198.51.100.0/24" {
		t.Fatalf("AllowedIPs = %q, want the row that was a prefix", got)
	}
}

func TestABareAddressBecomesAHostPrefix(t *testing.T) {
	if got := allowedLine(t, withSplit(1, `"203.0.113.7"`)); got != "203.0.113.7/32" {
		t.Fatalf("AllowedIPs = %q, want a host prefix", got)
	}
}

func parseAll(t *testing.T, line string) []netip.Prefix {
	t.Helper()
	prefixes := make([]netip.Prefix, 0)
	for _, part := range strings.Split(line, ", ") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil {
			t.Fatalf("%q is not a prefix in %q", part, line)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes
}

func contains(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// Documents are decoded with UseNumber, so a numeric mode arrives as json.Number.
func TestTheModeIsReadWhicheverWayTheClientWroteIt(t *testing.T) {
	for _, written := range []string{`2`, `"2"`} {
		document := strings.Replace(
			awgClientJSON(),
			`"config_version": 0,`,
			`"config_version": 0,
			 "splitTunnelType": `+written+`,
			 "splitTunnelSites": ["198.51.100.0/24"],`,
			1,
		)
		if got := allowedLine(t, document); strings.Contains(got, "198.51.100.0/24") {
			t.Errorf("splitTunnelType written as %s left the excluded range in: %s", written, got)
		}
	}
}

func TestOnlyTheChosenApplicationsMakesTheTunnelTheException(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
		 "appSplitTunnelType": 1,
		 "splitTunnelApps": ["C:/Program Files/App/app.exe"],`,
	)

	routing := routingOf([]byte(document))

	if !routing.AppInclude {
		t.Fatal("the include mode of the application half was not read")
	}
	if !routing.OwnsRoutes() {
		t.Error("the routes stayed with the tunnel service, which would lay a default route")
	}
	if routing.Metric() != fallbackRouteMetric {
		t.Errorf("metric %d, want the tunnel to lose to the physical interface",
			routing.Metric())
	}
	if routing.GuardsNames() {
		t.Error("names were restricted to the tunnel while the default path is not the tunnel")
	}
}

func TestExcludingApplicationsTakesTheRoutesFromTheTunnelService(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
		 "appSplitTunnelType": 2,
		 "splitTunnelApps": ["C:/Program Files/App/app.exe"],`,
	)

	routing := routingOf([]byte(document))

	if !routing.AppExclude || !routing.OwnsRoutes() {
		t.Error("the tunnel service kept the routes, and its blockAll would cut the excluded applications off")
	}
	if routing.Metric() != tunnelRouteMetric {
		t.Errorf("metric %d, want the tunnel to stay the default path", routing.Metric())
	}
	if !routing.GuardsNames() {
		t.Error("names were let past the tunnel while it is the default path")
	}
}

func TestAnIncludingListOfProgramsKeepsEveryAddressForTheChosen(t *testing.T) {
	document := strings.Replace(
		withApps("1", `"C:/Program Files/App/app.exe"`),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": 1,
		 "splitTunnelSites": ["198.51.100.0/24"],`,
		1,
	)

	routing := routingOf([]byte(document))

	for _, wanted := range []string{"0.0.0.0/0", "::/0", "198.51.100.0/24", "1.1.1.1/32", "1.0.0.1/32"} {
		if !slices.Contains(routing.TunnelPrefixes, netip.MustParsePrefix(wanted)) {
			t.Errorf("no route for %s in %v", wanted, routing.TunnelPrefixes)
		}
	}
	if got := allowedLine(t, document); !strings.Contains(got, "0.0.0.0/0") {
		t.Errorf("the peer accepts only %s, and the chosen programs reach nothing else", got)
	}
}

func TestRuleDestinationsLeaveTheDefaultsOut(t *testing.T) {
	document := strings.Replace(
		withApps("1", `"C:/Program Files/App/app.exe"`),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": 1,
		 "splitTunnelSites": ["198.51.100.0/24"],`,
		1,
	)

	destinations := routingOf([]byte(document)).RuleDestinations()

	for _, prefix := range destinations {
		if prefix.Bits() == 0 {
			t.Errorf("%s would open the whole tunnel to every program", prefix)
		}
	}
	if !slices.Contains(destinations, netip.MustParsePrefix("198.51.100.0/24")) {
		t.Errorf("destinations %v, want the listed site", destinations)
	}
}

// The same filter serves both engines, so the XRay session's routes lose the
// defaults of both families as the WireGuard ones do, and the caller's slice is
// not handed back to be written through.
func TestOnlyTheDefaultsOfEitherFamilyAreLeftOut(t *testing.T) {
	routes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("2001:db8::1/128"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	want := []netip.Prefix{routes[1], routes[3], routes[4]}

	got := withoutDefaults(routes)
	if !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
	got[0] = netip.MustParsePrefix("192.0.2.0/24")
	if routes[1] != netip.MustParsePrefix("203.0.113.7/32") {
		t.Error("the routes given were written through the answer")
	}
	if got := withoutDefaults(nil); len(got) != 0 {
		t.Errorf("nothing given kept %v", got)
	}
}

func TestAnExcludingSiteListHasNoSayUnderAnIncludingListOfPrograms(t *testing.T) {
	document := strings.Replace(
		withApps("1", `"C:/Program Files/App/app.exe"`),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": 2,
		 "splitTunnelSites": ["198.51.100.0/24"],`,
		1,
	)

	routing := routingOf([]byte(document))

	for _, prefix := range routing.TunnelPrefixes {
		if prefix.Bits() > 0 && prefix.Bits() < 32 {
			t.Errorf("%s is a piece of the complement, which would pull every program into the tunnel", prefix)
		}
	}
}

func TestOnlyTheChosenApplicationsWritesTableOff(t *testing.T) {
	document := awgClientJSON(
		`"config_version": 0,`,
		`"config_version": 0,
		 "appSplitTunnelType": 1,
		 "splitTunnelApps": ["C:/Program Files/App/app.exe"],`,
	)

	produced, err := WgQuickFromClientJSON([]byte(document))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(produced, "Table = off") {
		t.Errorf("no Table = off in:\n%s", produced)
	}
}

// Laid by the tunnel service, the list could not move while the session is up.
func TestASiteListAloneTakesTheRoutesOver(t *testing.T) {
	for _, test := range []struct {
		name string
		mode int
	}{
		{"including", 1},
		{"excluding", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := withSplit(test.mode, `"198.51.100.0/24"`)
			routing := routingOf([]byte(document))

			if got := tableLine(t, document); got != "off" {
				t.Fatalf("Table = %q, want off", got)
			}
			if !routing.GuardsNames() {
				t.Error("names are free to leave past the tunnel once its routes are ours")
			}
			if contains(routing.TunnelPrefixes, netip.MustParseAddr("198.51.100.7")) != (test.mode == 1) {
				t.Errorf("the tunnel's routes %v do not follow the list", routing.TunnelPrefixes)
			}
		})
	}
}

func TestAnExcludedSiteIsLetPastTheKillSwitchWithoutTheLocalNetwork(t *testing.T) {
	routing := routingOf([]byte(withSplit(2, `"198.51.100.0/24"`)))

	if !slices.Equal(routing.BypassPrefixes, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}) {
		t.Errorf("past the tunnel = %v, want the excluded site", routing.BypassPrefixes)
	}
}

func TestExcludeModeKeepsTheSecondFamilyOutWhereTheConfigLeftItOut(t *testing.T) {
	document := strings.Replace(
		awgClientJSON(`["0.0.0.0/0", "::/0"]`, `["0.0.0.0/0"]`),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": 2,
		 "splitTunnelSites": ["192.168.0.0/16"],`,
		1,
	)

	set := parseAll(t, allowedLine(t, document))
	if contains(set, netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("the excluded local network brought IPv6 back into the tunnel")
	}
	if !contains(set, netip.MustParseAddr("1.2.3.4")) {
		t.Fatal("IPv4 outside the exclusion left the tunnel too")
	}
}

func TestAnExclusionCoveringTheDeclaredRangeRefusesTheConfig(t *testing.T) {
	document := strings.Replace(withSplit(2, `"198.51.100.0/24"`),
		`"allowed_ips": ["0.0.0.0/0", "::/0"]`, `"allowed_ips": ["198.51.100.128/25"]`, 1)

	_, err := WgQuickFromClientJSON([]byte(document))

	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want the config refused rather than the declared range back", err)
	}
}

func TestAnExclusionCoveringPartOfTheDeclaredRangeKeepsTheRest(t *testing.T) {
	document := strings.Replace(withSplit(2, `"198.51.100.0/25"`),
		`"allowed_ips": ["0.0.0.0/0", "::/0"]`, `"allowed_ips": ["198.51.100.0/24"]`, 1)

	if got := allowedLine(t, document); got != "198.51.100.128/25" {
		t.Fatalf("AllowedIPs = %q, want the half left outside the exclusion", got)
	}
}

func TestADeclaredAddressWithoutALengthIsAHostPrefix(t *testing.T) {
	document := strings.Replace(awgClientJSON(),
		`"allowed_ips": ["0.0.0.0/0", "::/0"]`, `"allowed_ips": ["192.0.2.17", "2001:db8:1::/64"]`, 1)

	if got := allowedLine(t, document); got != "192.0.2.17/32, 2001:db8:1::/64" {
		t.Fatalf("AllowedIPs = %q, want the address as a host prefix beside the subnet", got)
	}
}

func TestPrefixesAreSortedByAddressAndThenByLength(t *testing.T) {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("9.0.0.0/8"),
		netip.MustParsePrefix("2001:db8::/32"),
	}

	got := sortedPrefixes(slices.Clone(prefixes))

	want := []netip.Prefix{prefixes[2], prefixes[1], prefixes[0], prefixes[3]}
	if !slices.Equal(got, want) {
		t.Errorf("sorted = %v, want %v", got, want)
	}
}
