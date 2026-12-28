package xray

import (
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/core"
)

// The client's two local network rules: the fixed one, then the one the core
// narrows to the connected subnets.
const connectedDocument = `{
  "log": {"loglevel": "none"},
  "outbounds": [
    {"protocol": "blackhole", "tag": "proxy"},
    {"protocol": "freedom", "tag": "direct"}
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {"type": "field", "ip": ["169.254.0.0/16"], "outboundTag": "direct", "ruleTag": "amnezia:local"},
      {"type": "field", "ip": ["10.0.0.0/8", "192.168.0.0/16"], "outboundTag": "direct", "ruleTag": "amnezia:local:bypass:connected"}
    ]
  }
}`

func connectedCore(t *testing.T, subnets ...string) *core.Instance {
	t.Helper()
	held := make([]netip.Prefix, 0, len(subnets))
	for _, subnet := range subnets {
		held = append(held, netip.MustParsePrefix(subnet))
	}
	SetConnectedSubnets(held)
	t.Cleanup(func() { SetConnectedSubnets(nil) })
	instance, err := core.StartInstance("json", []byte(connectedDocument))
	if err != nil {
		t.Fatalf("the core did not start: %v", err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance
}

func TestALocalNetworkLeavesPastTheTunnelOnlyInsideAConnectedSubnet(t *testing.T) {
	instance := connectedCore(t, "192.168.1.0/24", "203.0.113.0/24")

	for address, direct := range map[string]bool{
		"192.168.1.20":  true,
		"192.168.2.20":  false,
		"10.20.0.5":     false,
		"203.0.113.9":   false,
		"169.254.10.20": true,
	} {
		routes, err := Explain(instance, "", []netip.Addr{netip.MustParseAddr(address)})
		if err != nil {
			t.Fatal(err)
		}
		if got := routes[0].Outbound == "direct"; got != direct {
			t.Errorf("%s goes to %+v, want direct %v", address, routes[0], direct)
		}
	}
}

func TestTheConnectedSubnetsMoveWithoutANewCore(t *testing.T) {
	instance := connectedCore(t)
	address := []netip.Addr{netip.MustParseAddr("10.20.0.5")}

	if routes, _ := Explain(instance, "", address); routes[0].Outbound == "direct" {
		t.Fatalf("with no network the local network went past the tunnel: %+v", routes[0])
	}
	SetConnectedSubnets([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")})
	routes, _ := Explain(instance, "", address)
	if want := (Route{Address: "10.20.0.5", Outbound: "direct", RuleTag: "amnezia:local:bypass:connected", Matched: true}); routes[0] != want {
		t.Errorf("route = %+v, want %+v", routes[0], want)
	}
}
