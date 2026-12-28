package netrules

import (
	"testing"

	"verqis-service/internal/netid"
)

func network(subnet string) netid.Fingerprint {
	return netid.Fingerprint{
		Transport: netid.TransportWiFi,
		Subnet:    subnet,
		Gateway:   "10.0.0.1",
	}
}

var (
	home    = network("192.168.1.0/24")
	cafe    = network("10.10.10.0/24")
	airport = network("172.16.0.0/16")
)

// places trusts each network whatever router stands in it.
func places(networks ...netid.Fingerprint) []Place {
	trusted := make([]Place, 0, len(networks))
	for _, network := range networks {
		trusted = append(trusted, Place{Fingerprint: network})
	}
	return trusted
}

func at(network netid.Fingerprint) netid.Network { return netid.Network{Fingerprint: network} }

func decider(trusted []Place, connect bool) *Decider {
	decider := &Decider{}
	decider.SetRules(Rules{Trusted: trusted, Connect: connect})
	return decider
}

const (
	up   = TunnelUp
	down = TunnelDown
)

func TestTheTunnelComesDownAtHomeAndBackUpElsewhere(t *testing.T) {
	rules := decider(places(home), false)

	if action := rules.Decide(at(home), up); action != Lower {
		t.Fatalf("at home the action was %q, want lower", action)
	}
	if !rules.DownByRule() {
		t.Error("the tunnel is down and nothing says a rule did it")
	}
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Fatalf("in a café the action was %q, want raise", action)
	}
	if rules.DownByRule() {
		t.Error("a tunnel that was raised again is still marked as held down")
	}
}

func TestASequenceOfNetworksGivesOneTransitionEach(t *testing.T) {
	rules := decider(places(home), true)

	for _, step := range []struct {
		where    netid.Fingerprint
		tunnelUp Tunnel
		want     Action
	}{
		{cafe, down, Raise},
		{cafe, up, Nothing},
		{home, up, Lower},
		{home, down, Nothing},
		{home, down, Nothing},
		{airport, down, Raise},
		{airport, up, Nothing},
	} {
		if action := rules.Decide(at(step.where), step.tunnelUp); action != step.want {
			t.Errorf("%v with the tunnel up=%v: %q, want %q",
				step.where, step.tunnelUp, action, step.want)
		}
	}
}

func TestWithoutAutomaticConnectionOnlyWhatARuleLoweredComesBack(t *testing.T) {
	rules := decider(places(home), false)

	if action := rules.Decide(at(cafe), down); action != Nothing {
		t.Fatalf("a foreign network raised a tunnel nobody asked for: %q", action)
	}

	if action := rules.Decide(at(home), up); action != Lower {
		t.Fatalf("at home the action was %q, want lower", action)
	}
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Errorf("what the rule lowered was not put back: %q", action)
	}
}

func TestARaiseThatDidNotComeUpIsAskedForAgain(t *testing.T) {
	rules := decider(places(home), false)

	if action := rules.Decide(at(home), up); action != Lower {
		t.Fatalf("at home the action was %q, want lower", action)
	}
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Fatalf("in a café the action was %q, want raise", action)
	}
	if rules.DownByRule() {
		t.Error("a tunnel being raised is marked as held down by a rule")
	}
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Errorf("the raise that failed was not asked for again: %q", action)
	}

	if action := rules.Decide(at(cafe), up); action != Nothing {
		t.Fatalf("action = %q, want nothing", action)
	}
	if action := rules.Decide(at(cafe), down); action != Nothing {
		t.Errorf("a tunnel that came up and dropped by itself was raised by the rule: %q", action)
	}
}

func TestWithAutomaticConnectionAForeignNetworkIsEnough(t *testing.T) {
	rules := decider(places(home), true)

	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Errorf("action = %q, want raise", action)
	}
}

func TestSwitchingTheTunnelOffByHandHoldsUntilTheNetworkChanges(t *testing.T) {
	rules := decider(places(home), true)

	rules.Stopped(cafe)
	if action := rules.Decide(at(cafe), down); action != Nothing {
		t.Fatalf("the tunnel came back where it was switched off: %q", action)
	}
	if action := rules.Decide(at(cafe), down); action != Nothing {
		t.Fatalf("it came back on the second settle: %q", action)
	}
	if action := rules.Decide(at(airport), down); action != Raise {
		t.Errorf("a new network did not raise it again: %q", action)
	}
}

func TestReturningToWhereItWasSwitchedOffRaisesItAgain(t *testing.T) {
	rules := decider(places(home), true)

	rules.Stopped(cafe)
	if action := rules.Decide(at(airport), down); action != Raise {
		t.Fatalf("action = %q, want raise", action)
	}
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Errorf("action = %q, want raise", action)
	}
}

func TestConnectingByHandClearsWhatARuleWasRemembering(t *testing.T) {
	rules := decider(places(home), false)

	if action := rules.Decide(at(home), up); action != Lower {
		t.Fatalf("action = %q, want lower", action)
	}
	rules.Started()
	if rules.DownByRule() {
		t.Error("a tunnel that was started by hand is still marked as held down")
	}
	if action := rules.Decide(at(cafe), down); action != Nothing {
		t.Errorf("action = %q, want nothing", action)
	}
}

func TestNoNetworkDecidesNothing(t *testing.T) {
	rules := decider(places(home), true)

	if action := rules.Decide(at(netid.Fingerprint{}), down); action != Nothing {
		t.Errorf("action = %q, want nothing", action)
	}
	if action := rules.Decide(at(netid.Fingerprint{}), up); action != Nothing {
		t.Errorf("action = %q over a live tunnel, want nothing", action)
	}
}

func TestWithoutASingleRuleNothingHappens(t *testing.T) {
	rules := decider(nil, true)

	if action := rules.Decide(at(cafe), down); action != Nothing {
		t.Errorf("action = %q, want nothing", action)
	}
	if action := rules.Decide(at(cafe), up); action != Nothing {
		t.Errorf("action = %q over a live tunnel, want nothing", action)
	}
}

func TestForgettingTheLastNetworkReleasesTheHold(t *testing.T) {
	rules := decider(places(home), true)
	if action := rules.Decide(at(home), up); action != Lower {
		t.Fatalf("action = %q, want lower", action)
	}

	rules.SetRules(Rules{})
	if rules.DownByRule() {
		t.Error("the tunnel is still marked as held down by a rule that is gone")
	}
}

func TestATrustedNetworkIsRecognisedByEveryHalfOfIt(t *testing.T) {
	rules := Rules{Trusted: places(home)}

	if !rules.Trusts(at(home)) {
		t.Error("the network in the list was not recognised")
	}
	for name, other := range map[string]netid.Fingerprint{
		"another subnet":  network("192.168.2.0/24"),
		"another gateway": {Transport: netid.TransportWiFi, Subnet: home.Subnet, Gateway: "10.0.0.2"},
		"the wire":        {Transport: netid.TransportEthernet, Subnet: home.Subnet, Gateway: home.Gateway},
		"nothing at all":  {},
	} {
		if rules.Trusts(at(other)) {
			t.Errorf("%s was taken for the trusted network", name)
		}
	}
}

func TestAHandHoldsTheRulesUntilTheNetworkChanges(t *testing.T) {
	home := netid.Fingerprint{Transport: netid.TransportWiFi, Subnet: "192.168.1.0/24", Gateway: "192.168.1.1"}
	cafe := netid.Fingerprint{Transport: netid.TransportWiFi, Subnet: "10.0.0.0/24", Gateway: "10.0.0.1"}
	var d Decider
	d.SetRules(Rules{Trusted: places(home)})
	d.Hold(home)

	if action := d.Decide(at(home), up); action != Nothing {
		t.Fatalf("a held network lowered the tunnel: %q", action)
	}
	if d.Held(cafe) {
		t.Fatal("the hold followed the device to another network")
	}
	if action := d.Decide(at(home), up); action != Lower {
		t.Fatalf("back home after leaving, got %q", action)
	}
}

func TestForgettingTheNetworkThatHeldTheTunnelDownGivesItBack(t *testing.T) {
	rules := decider(places(home), false)
	if action := rules.Decide(at(home), up); action != Lower {
		t.Fatalf("action = %q, want lower", action)
	}

	rules.SetRules(Rules{})
	if action := rules.Decide(at(home), down); action != Raise {
		t.Fatalf("what the forgotten network took down stayed down: %q", action)
	}
	if action := rules.Decide(at(home), up); action != Nothing {
		t.Errorf("action = %q over the tunnel given back, want nothing", action)
	}
	if action := rules.Decide(at(home), down); action != Nothing {
		t.Errorf("without a rule a tunnel that went down was raised: %q", action)
	}
}

func TestTheSameEmptyRulesAgainKeepTheTunnelOwedBack(t *testing.T) {
	rules := decider(places(home), false)
	if action := rules.Decide(at(home), up); action != Lower {
		t.Fatalf("action = %q, want lower", action)
	}

	rules.SetRules(Rules{})
	rules.SetRules(Rules{})
	if action := rules.Decide(at(home), down); action != Raise {
		t.Fatalf("the empty rules stated again dropped what was owed back: %q", action)
	}

	rules.SetRules(Rules{})
	rules.Stopped(home)
	rules.SetRules(Rules{})
	if action := rules.Decide(at(cafe), down); action != Nothing {
		t.Errorf("a stop by hand left the tunnel owed back: %q", action)
	}
}

func TestTakingConnectBackCallsOffTheRaiseItDecidedAlone(t *testing.T) {
	rules := decider(places(home), true)
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Fatalf("action = %q, want raise", action)
	}

	rules.SetRules(Rules{Trusted: places(home)})
	if rules.Raising() {
		t.Error("the raise Connect decided is still wanted without Connect")
	}
	if action := rules.Decide(at(cafe), down); action != Nothing {
		t.Errorf("without Connect the tunnel was raised again: %q", action)
	}

	rules.SetRules(Rules{Trusted: places(home), Connect: true})
	rules.Decide(at(home), up)
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Fatalf("action = %q, want raise", action)
	}
	rules.SetRules(Rules{Trusted: places(home)})
	if !rules.Raising() {
		t.Error("taking Connect back called off the return of what a rule lowered")
	}
}

func TestAStartOnItsWayIsLoweredAtHomeAndLeftToComeUpElsewhere(t *testing.T) {
	rules := decider(places(home), false)
	if action := rules.Decide(at(home), up); action != Lower {
		t.Fatalf("action = %q, want lower", action)
	}
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Fatalf("action = %q, want raise", action)
	}

	if action := rules.Decide(at(cafe), TunnelComing); action != Nothing {
		t.Errorf("a raise on its way was asked for twice: %q", action)
	}
	if action := rules.Decide(at(home), TunnelComing); action != Lower {
		t.Fatalf("a raise on its way went on at home: %q", action)
	}
	if action := rules.Decide(at(cafe), down); action != Raise {
		t.Errorf("what the rule called off at home was not raised again: %q", action)
	}
}

func TestANetworkBoundToItsRouterIsNotItsNamesake(t *testing.T) {
	const router, stranger = "a4:2b:b0:11:22:33", "a4:2b:b0:44:55:66"
	for _, test := range []struct {
		bound, seen string
		want        bool
	}{
		{"", "", true},
		{"", stranger, true},
		{router, router, true},
		{router, "A4:2B:B0:11:22:33", true},
		{router, stranger, false},
		{router, "", false},
	} {
		rules := decider([]Place{{Fingerprint: home, GatewayMAC: test.bound}}, false)
		where := netid.Network{Fingerprint: home, GatewayMAC: test.seen}
		if lowered := rules.Decide(where, up) == Lower; lowered != test.want {
			t.Errorf("bound to %q and seeing %q lowered = %v, want %v", test.bound, test.seen, lowered, test.want)
		}
	}
}

// Walking from home into a namesake puts back the tunnel home took down.
func TestANamesakeOfATrustedNetworkRaisesTheTunnel(t *testing.T) {
	rules := decider([]Place{{Fingerprint: home, GatewayMAC: "a4:2b:b0:11:22:33"}}, false)
	if action := rules.Decide(netid.Network{Fingerprint: home, GatewayMAC: "a4:2b:b0:11:22:33"}, up); action != Lower {
		t.Fatalf("action = %q, want lower", action)
	}
	if action := rules.Decide(netid.Network{Fingerprint: home, GatewayMAC: "a4:2b:b0:44:55:66"}, down); action != Raise {
		t.Errorf("action = %q, want raise", action)
	}
}
