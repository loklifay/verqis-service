package xray

import (
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/core"
)

// A document shaped as the client writes it: tagged rules, the proxy first and
// so the default, nothing listening.
const explainedDocument = `{
  "log": {"loglevel": "none"},
  "outbounds": [
    {"protocol": "blackhole", "tag": "proxy"},
    {"protocol": "freedom", "tag": "direct"},
    {"protocol": "blackhole", "tag": "block"}
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {"type": "field", "domain": ["full:ads.example.ru"], "outboundTag": "block", "ruleTag": "amnezia:domain:block"},
      {"type": "field", "domain": ["domain:example.ru"], "outboundTag": "direct", "ruleTag": "amnezia:zone:bypass"},
      {"type": "field", "ip": ["198.51.100.0/24"], "outboundTag": "direct", "ruleTag": "amnezia:ip:bypass"}
    ]
  }
}`

func explainedCore(t *testing.T) *core.Instance {
	t.Helper()
	instance, err := core.StartInstance("json", []byte(explainedDocument))
	if err != nil {
		t.Fatalf("the core did not start: %v", err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance
}

func TestTheRouterOfTheCoreNamesTheRuleThatMatched(t *testing.T) {
	routes, err := Explain(explainedCore(t), "www.example.ru", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := Route{Outbound: "direct", RuleTag: "amnezia:zone:bypass", Matched: true}
	if len(routes) != 1 || routes[0] != want {
		t.Errorf("routes = %+v, want %+v", routes, want)
	}
}

func TestANameAndItsAddressesAreAskedTogether(t *testing.T) {
	routes, err := Explain(
		explainedCore(t),
		"ads.example.ru",
		[]netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.1")},
	)
	if err != nil {
		t.Fatal(err)
	}
	for index, route := range routes {
		if route.RuleTag != "amnezia:domain:block" || route.Outbound != "block" {
			t.Errorf("route %d = %+v, want the name rule", index, route)
		}
	}
	if routes[0].Address != "198.51.100.7" {
		t.Errorf("address = %q", routes[0].Address)
	}
}

func TestAnAddressWithoutANameIsAskedByTheAddress(t *testing.T) {
	routes, err := Explain(
		explainedCore(t),
		"",
		[]netip.Addr{netip.MustParseAddr("198.51.100.7")},
	)
	if err != nil {
		t.Fatal(err)
	}
	if routes[0].RuleTag != "amnezia:ip:bypass" {
		t.Errorf("route = %+v, want the address rule", routes[0])
	}
}

func TestWhatNoRuleMatchedGoesByTheFirstOutbound(t *testing.T) {
	routes, err := Explain(explainedCore(t), "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := Route{Outbound: "proxy"}
	if routes[0] != want {
		t.Errorf("route = %+v, want %+v", routes[0], want)
	}
}
