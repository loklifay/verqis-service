package dnsroute

import (
	"slices"
	"testing"

	"verqis-service/internal/clienttest"
	"verqis-service/internal/flowcond"
)

// The cases the client's XRay document and the Android classifier are held to as well.
// Skipped without the client checkout.
const flowCasesPath = "../../../verqis-client/test/data/traffic/flow_rule_cases.json"

// A route carries no port, so the cases that send a held flow anywhere but to a refusal are the
// other engines'.
func TestAFlowGoesAsTheClientAndTheClassifierSay(t *testing.T) {
	type writtenRule struct {
		Rule
		Network string `json:"network"`
		Ports   string `json:"ports"`
	}
	var shared struct {
		Cases []struct {
			About   string        `json:"about"`
			Default Direction     `json:"default"`
			Rules   []writtenRule `json:"rules"`
			Asked   []struct {
				Name    string `json:"name"`
				Network string `json:"network"`
				Port    uint16 `json:"port"`
				Decides int    `json:"decides"`
			} `json:"asked"`
		} `json:"cases"`
	}
	clienttest.Cases(t, flowCasesPath, &shared)
	protocols := map[string]uint8{"tcp": 6, "udp": 17}

	ran := 0
	for _, testCase := range shared.Cases {
		if slices.ContainsFunc(testCase.Rules, func(rule writtenRule) bool {
			return rule.Direction != DirectionBlock && rule.Network+rule.Ports != ""
		}) {
			continue
		}
		ran++
		t.Run(testCase.About, func(t *testing.T) {
			var list []Rule
			for _, rule := range testCase.Rules {
				when, err := flowcond.Parse(rule.Network, rule.Ports)
				if err != nil {
					t.Fatal(err)
				}
				rule.When = when
				list = append(list, rule.Rule)
			}
			rules := NameRules(list, testCase.Default)

			for _, asked := range testCase.Asked {
				want := testCase.Default
				if asked.Decides >= 0 {
					want = testCase.Rules[asked.Decides].Direction
				}
				got, found := rules.Match(asked.Name)
				if !found {
					got = rules.Default
				}
				if slices.ContainsFunc(rules.HeldFor(asked.Name), func(when flowcond.Condition) bool {
					return when.Holds(protocols[asked.Network], asked.Port)
				}) {
					got = DirectionBlock
				}
				if got != want {
					t.Errorf("%s %s/%d goes %s, want %s", asked.Name, asked.Network, asked.Port, got, want)
				}
			}
		})
	}
	if ran == 0 {
		t.Fatal("no case this service can act on")
	}
}
