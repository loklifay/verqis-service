package tunnel

import (
	"net/netip"
	"strings"
	"testing"

	"verqis-service/internal/clienttest"
	"verqis-service/internal/route"
)

// The cases the client's draft and the Android classifier are held to as well.
// Skipped without the client checkout.
const addressCasesPath = "../../../verqis-client/test/data/traffic/address_rule_cases.json"

type addressCase struct {
	About     string              `json:"about"`
	Default   string              `json:"default"`
	Countries map[string][]string `json:"countries"`
	Rules     []struct {
		Kind      string `json:"kind"`
		Value     string `json:"value"`
		Direction string `json:"direction"`
	} `json:"rules"`
	Asked   string `json:"asked"`
	Goes    string `json:"goes"`
	Decides int    `json:"decides"`
}

// clientDocument is what the client writes for the WireGuard family on the
// desktop: the addresses that disagree with the default as the split list,
// an empty including list when only countries go in, and every address rule.
func (c addressCase) clientDocument() string {
	var sites, rules []string
	countryIntoTunnel := false
	for _, entry := range c.Rules {
		rules = append(rules, rule(entry.Kind, entry.Value, entry.Direction))
		switch {
		case entry.Kind == "geoip":
			countryIntoTunnel = countryIntoTunnel || entry.Direction == "tunnel"
		case entry.Direction != "block" && entry.Direction != c.Default:
			sites = append(sites, entry.Value)
		}
	}
	mode := "0"
	switch {
	case c.Default == "bypass" && (len(sites) > 0 || countryIntoTunnel):
		mode = "1"
	case c.Default == "tunnel" && len(sites) > 0:
		mode = "2"
	}
	listed := ""
	if len(sites) > 0 {
		listed = `"` + strings.Join(sites, `", "`) + `"`
	}
	return strings.Replace(withNames(c.Default, rules...),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": `+mode+`,
		 "splitTunnelSites": [`+listed+`],`,
		1,
	)
}

// The routes and filters decide an adapter's flow, which [routeTable.explain]
// answers by. A port's flow is decided by its policy, asked the same.
func TestAnAddressGoesAsTheClientAndTheClassifierSay(t *testing.T) {
	var parsed struct {
		Cases []addressCase `json:"cases"`
	}
	clienttest.Cases(t, addressCasesPath, &parsed)
	if len(parsed.Cases) == 0 {
		t.Fatal("no cases in the file")
	}

	for _, testCase := range parsed.Cases {
		t.Run(testCase.About, func(t *testing.T) {
			geoipTable(t, testCase.Countries)
			document := testCase.clientDocument()
			table := explained(document)
			asked := netip.MustParseAddr(testCase.Asked)

			verdicts := table.explain("", []netip.Addr{asked}, countriesOf(table.routing.Countries))
			if len(verdicts) != 1 {
				t.Fatalf("verdicts = %+v, want one", verdicts)
			}
			got := verdicts[0]
			if got.Direction != testCase.Goes {
				t.Errorf("the adapter sends %s %s, want %s (%+v)", testCase.Asked, got.Direction, testCase.Goes, got)
			}
			if testCase.Decides < 0 {
				if got.Reason != reasonDefault {
					t.Errorf("the adapter names %+v, want the default", got)
				}
			} else if want := testCase.Rules[testCase.Decides]; !namesRule(got, want.Kind, want.Value) {
				t.Errorf("the adapter names %+v, want %s %s", got, want.Kind, want.Value)
			}

			policy := proxyPolicyOf([]byte(document), true, route.Physical{}).Indexed()
			if direction := policy.ForAddress(asked); string(direction) != testCase.Goes {
				t.Errorf("the port sends %s %s, want %s", testCase.Asked, direction, testCase.Goes)
			}
		})
	}
}

// namesRule: the split list comes back as its prefix, which the client reads as
// the rule it came from.
func namesRule(verdict RouteVerdict, kind, value string) bool {
	if verdict.Reason == reasonRoute {
		written, ok := parsePrefix(value)
		return kind == "ip" && ok && verdict.Prefix == written.String()
	}
	return verdict.Reason == reasonRule && verdict.Rule != nil &&
		verdict.Rule.Kind == kind && verdict.Rule.Value == value
}
