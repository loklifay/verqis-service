package tunnel

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/netid"
	"verqis-service/internal/proxy"
	"verqis-service/internal/route"
)

// proxyJSON is the usual client config with the proxy block added.
func proxyJSON(block string) string {
	return strings.Replace(
		awgClientJSON(),
		`"config_version": 0,`,
		`"config_version": 0,
		 "proxy": `+block+`,`,
		1,
	)
}

func TestAConfigWithoutTheBlockRaisesAnAdapter(t *testing.T) {
	if session := ProxySessionFrom([]byte(awgClientJSON())); session.Wanted() {
		t.Errorf("session = %+v, want no port at all", session)
	}
}

func TestTheBlockSaysWhereToListenAndWithWhat(t *testing.T) {
	session := ProxySessionFrom([]byte(proxyJSON(
		`{"mode": "loopback", "port": 1081, "user": "someone", "password": "secret"}`,
	)))

	if !session.Wanted() || session.Shared() {
		t.Fatalf("session = %+v, want a port on loopback", session)
	}
	if session.User != "someone" || session.Password != "secret" {
		t.Errorf("credentials = %q/%q, want the ones in the document", session.User, session.Password)
	}
	if want := netip.MustParseAddrPort("127.0.0.1:1081"); session.Listen() != want {
		t.Errorf("listen = %v, want %v", session.Listen(), want)
	}
}

func TestTheSharingModeListensBeyondThisMachine(t *testing.T) {
	session := ProxySessionFrom([]byte(proxyJSON(
		`{"mode": "share", "port": 1080, "user": "someone", "password": "secret"}`,
	)))

	if !session.Shared() {
		t.Fatalf("session = %+v, want the sharing mode", session)
	}
	if want := netip.MustParseAddrPort("0.0.0.0:1080"); session.Listen() != want {
		t.Errorf("listen = %v, want %v", session.Listen(), want)
	}
}

func TestAForgottenPortFallsBackToTheOneTheClientOffers(t *testing.T) {
	session := ProxySessionFrom([]byte(proxyJSON(`{"mode": "loopback", "user": "a", "password": "b"}`)))

	if want := netip.MustParseAddrPort("127.0.0.1:1080"); session.Listen() != want {
		t.Errorf("listen = %v, want %v", session.Listen(), want)
	}
}

func TestAModeNobodyKnowsRaisesNothing(t *testing.T) {
	session := ProxySessionFrom([]byte(proxyJSON(`{"mode": "http", "port": 1080}`)))

	if session.Wanted() {
		t.Errorf("session = %+v, want no port at all", session)
	}
}

func proxyPlanFrom(raw []byte, rules bool) proxyPlan {
	document, _ := jsondoc.Decode(raw)
	return must(proxyPlanOf(document, rules))
}

func proxyPolicyOf(raw []byte, rules bool, physical route.Physical) proxy.Policy {
	return proxyPlanFrom(raw, rules).policyOn(physical)
}

func TestThePolicyOfTheSessionReachesTheListener(t *testing.T) {
	raw := []byte(strings.Replace(
		proxyJSON(`{"mode": "loopback", "port": 1080, "user": "a", "password": "b"}`),
		`"config_version": 0,`,
		`"config_version": 0,
		 "splitTunnelType": 2,
		 "bypassLocalNetwork": true,
		 "splitTunnelSites": ["192.168.0.0/16"],
		 "domainRules": [{"kind": "zone", "value": "example.com", "direction": "bypass"}],
		 "splitTunnelDefault": "tunnel",`,
		1,
	))

	policy := proxyPolicyOf(raw, true, route.Physical{})

	if direction, matched := policy.ForName("files.example.com"); !matched || direction != dnsroute.DirectionBypass {
		t.Errorf("the named zone went %q (matched %v), want past the tunnel", direction, matched)
	}
	if direction := policy.ForAddress(netip.MustParseAddr("192.168.1.5")); direction != dnsroute.DirectionBypass {
		t.Errorf("the local network went %q, want past the tunnel", direction)
	}
	if direction := policy.ForAddress(netip.MustParseAddr("93.184.216.34")); direction != dnsroute.DirectionTunnel {
		t.Errorf("everything else went %q, want the tunnel", direction)
	}
}

func TestASessionThatTurnedTheRulesOffCarriesEverything(t *testing.T) {
	raw := []byte(strings.Replace(
		proxyJSON(`{"mode": "loopback", "port": 1080, "user": "a", "password": "b", "rules": false}`),
		`"config_version": 0,`,
		`"config_version": 0,
		 "domainRules": [{"kind": "zone", "value": "example.com", "direction": "bypass"}],`,
		1,
	))
	session := ProxySessionFrom(raw)
	if session.Rules {
		t.Fatal("the block said the rules were off and it was not read")
	}

	policy := proxyPolicyOf(raw, session.Rules, route.Physical{})
	if _, matched := policy.ForName("files.example.com"); matched {
		t.Error("a rule acted in a session that switched them off")
	}
	if direction := policy.ForAddress(netip.MustParseAddr("93.184.216.34")); direction != dnsroute.DirectionTunnel {
		t.Errorf("the default went %q, want the tunnel", direction)
	}
}

func TestTheProxyModeAnswersForEveryProtocol(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	session := ProxySession{Mode: ProxyLoopback, Port: 1080, User: "a", Password: "b"}

	for _, protocol := range []string{protocolAwg, protocolWireGuard, protocolXray, protocolSSXray} {
		chosen, err := manager.backendFor(protocol, session)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", protocol, err)
		}
		if chosen != backend(manager.proxy) {
			t.Errorf("%s went somewhere other than the proxy controller", protocol)
		}
	}
}

func TestTheProxyModeIsRefusedUnderAKillSwitch(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.killSwitch.SetMode(killswitch.Strict, nil)
	t.Cleanup(func() { manager.killSwitch.SetMode(killswitch.Off, nil) })

	session := ProxySession{Mode: ProxyLoopback, Port: 1080, User: "a", Password: "b"}
	if _, err := manager.backendFor(protocolAwg, session); !errors.Is(err, ErrProxyRefused) {
		t.Errorf("error = %v, want the refusal", err)
	}
}

// Without owned routes the split list reaches the engine only as AllowedIPs, so the
// listener must decide by it too: the peer drops anything outside it.
func TestTheSplitListDecidesInsideThePort(t *testing.T) {
	excluding := []byte(withSites("2", "198.51.100.0/24"))
	policy := proxyPolicyOf(excluding, true, route.Physical{})
	if direction := policy.ForAddress(netip.MustParseAddr("198.51.100.7")); direction != dnsroute.DirectionBypass {
		t.Errorf("an excluded address went %q, want past the tunnel", direction)
	}
	if direction := policy.ForAddress(netip.MustParseAddr("192.0.2.1")); direction != dnsroute.DirectionTunnel {
		t.Errorf("the rest went %q, want the tunnel", direction)
	}

	including := []byte(withSites("1", "198.51.100.0/24"))
	for _, rules := range []bool{true, false} {
		policy := proxyPolicyOf(including, rules, route.Physical{})
		if direction := policy.ForAddress(netip.MustParseAddr("198.51.100.7")); direction != dnsroute.DirectionTunnel {
			t.Errorf("rules %v: a listed address went %q, want the tunnel", rules, direction)
		}
		if direction := policy.ForAddress(netip.MustParseAddr("192.0.2.1")); direction != dnsroute.DirectionBypass {
			t.Errorf("rules %v: an unlisted address went %q, want past the tunnel", rules, direction)
		}
	}
}

func TestThePortNarrowsTheConnectedOnlyNetworksOnTheNetworkItOpenedOn(t *testing.T) {
	document := []byte(strings.Replace(
		withSites("2", "169.254.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, "connectedLocalNetworks": ["192.168.0.0/16"],`,
		1,
	))
	home := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7}}}

	policy := proxyPolicyOf(document, true, home)

	if direction := policy.ForAddress(netip.MustParseAddr("192.168.1.5")); direction != dnsroute.DirectionBypass {
		t.Errorf("an address on the network went %q, want past the tunnel", direction)
	}
	if direction := policy.ForAddress(netip.MustParseAddr("192.168.7.5")); direction != dnsroute.DirectionTunnel {
		t.Errorf("an address off the network went %q, want the tunnel", direction)
	}
}

func TestAnOpenPortFollowsTheConnectedOnlyNetworksToTheNextNetwork(t *testing.T) {
	document := []byte(strings.Replace(
		withSites("2", "169.254.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, "connectedLocalNetworks": ["192.168.0.0/16"],`,
		1,
	))
	plan := proxyPlanFrom(document, true)
	server := &proxy.Server{}
	server.SetPolicy(plan.policyOn(route.Physical{}))
	standing := route.Physical{}
	controller := newProxyController()
	controller.server, controller.policyOn, controller.table = server, plan.policyOn, plan.table
	controller.readPhysical = func(uint64) (route.Physical, error) { return standing, nil }
	host := netip.MustParseAddr("192.168.1.5")

	standing.Connected = []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7}}
	controller.rebindToNetwork()
	if direction := server.CurrentPolicy().ForAddress(host); direction != dnsroute.DirectionBypass {
		t.Errorf("on the network the host went %q, want past the tunnel", direction)
	}
	if verdict := controller.table.explainPort(server.CurrentPolicy(), "", []netip.Addr{host}, noCountry).Explanations.([]RouteVerdict)[0]; verdict.Prefix != "192.168.0.0/16" {
		t.Errorf("explained as %+v, want the network the client named", verdict)
	}

	standing.Connected = nil
	controller.rebindToNetwork()
	if direction := server.CurrentPolicy().ForAddress(host); direction != dnsroute.DirectionTunnel {
		t.Errorf("off the network the host went %q, want the tunnel", direction)
	}
}

// A network that would not read is no move: the port keeps the local networks
// of the one it stands on, the read is owed, and the next network is followed.
func TestAPortKeepsItsNetworkWhenTheNextWouldNotReadAndReadsItAgain(t *testing.T) {
	document := []byte(strings.Replace(
		withSites("2", "169.254.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, "connectedLocalNetworks": ["192.168.0.0/16"],`,
		1,
	))
	plan := proxyPlanFrom(document, true)
	server := &proxy.Server{}
	server.SetPolicy(plan.policyOn(route.Physical{}))
	home := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LUID: 7}}}
	next := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.7.0/24"), LUID: 9}}}
	reads := []func() (route.Physical, error){
		func() (route.Physical, error) { return home, nil },
		func() (route.Physical, error) { return route.Physical{}, errors.New("the table would not read") },
		func() (route.Physical, error) { return route.Physical{V4: next.V4, Unread: route.UnreadSubnets}, nil },
	}
	controller := newProxyController()
	controller.generation = 1
	controller.server, controller.policyOn, controller.table = server, plan.policyOn, plan.table
	controller.readPhysical = func(uint64) (route.Physical, error) {
		if len(reads) == 0 {
			return next, nil
		}
		read := reads[0]
		reads = reads[1:]
		return read()
	}
	var again []func()
	controller.owedNetworkRead.Schedule = func(_ time.Duration, retry func()) { again = append(again, retry) }
	homeHost, nextHost := netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("192.168.7.5")

	for range 3 {
		controller.rebindToNetwork()
	}
	if direction := server.CurrentPolicy().ForAddress(homeHost); direction != dnsroute.DirectionBypass {
		t.Fatalf("after a read that failed the host at home went %q, want past the tunnel", direction)
	}
	if len(again) != 1 {
		t.Fatalf("%d reads owed, want one", len(again))
	}

	again[0]()

	if direction := server.CurrentPolicy().ForAddress(nextHost); direction != dnsroute.DirectionBypass {
		t.Errorf("on the next network its host went %q, want past the tunnel", direction)
	}
	if direction := server.CurrentPolicy().ForAddress(homeHost); direction != dnsroute.DirectionTunnel {
		t.Errorf("on the next network the host at home went %q, want the tunnel", direction)
	}
	if controller.owedNetworkRead.owed() {
		t.Error("a read that succeeded is still owed")
	}
}

func TestThePortSendsANetworkBehindAGatewayDirectOnlyBesideIt(t *testing.T) {
	document := []byte(strings.Replace(
		withSites("2", "169.254.0.0/16"),
		`"config_version": 0,`,
		`"config_version": 0, "bypassLocalNetwork": true, "localNetworks": ["10.50.0.0/16", "169.254.0.0/16"],
		 "localNetworkRoutes": [{"network": "10.50.0.0/16", "gateway": "192.168.10.1"}],`,
		1,
	))
	home := route.Physical{Connected: []route.Subnet{{Prefix: netip.MustParsePrefix("192.168.10.0/24"), LUID: 7}}}
	host := netip.MustParseAddr("10.50.1.5")

	if direction := proxyPolicyOf(document, true, home).ForAddress(host); direction != dnsroute.DirectionBypass {
		t.Errorf("beside the gateway the host went %q, want direct", direction)
	}
	if direction := proxyPolicyOf(document, true, route.Physical{}).ForAddress(host); direction != dnsroute.DirectionTunnel {
		t.Errorf("away from it the host went %q, want the tunnel", direction)
	}
}

// The first adapter in the table may be a container's or a hypervisor's, whose
// address no neighbour can dial.
func TestTheSharedPortIsNamedOnEachNetworkTheMachineLeavesBy(t *testing.T) {
	const (
		cable     = 2
		radio     = 3
		container = 9
	)
	addresses := map[uint64][]netip.Prefix{
		container: {netip.MustParsePrefix("172.17.0.1/16")},
		cable:     {netip.MustParsePrefix("10.0.0.20/24")},
		radio:     {netip.MustParsePrefix("192.168.1.31/24"), netip.MustParsePrefix("192.168.1.20/24")},
	}
	transports := map[uint64]netid.Transport{cable: netid.TransportEthernet, radio: netid.TransportWiFi}
	for _, machine := range []struct {
		name      string
		waysOut   []uint64
		addresses map[uint64][]netip.Prefix
		want      []string
	}{
		{"a container listed first", []uint64{radio}, addresses, []string{"wifi 192.168.1.20"}},
		{"a cable beside the radio", []uint64{cable, radio}, addresses, []string{"ethernet 10.0.0.20", "wifi 192.168.1.20"}},
		{"only a unique local address", []uint64{radio}, map[uint64][]netip.Prefix{
			radio: {netip.MustParsePrefix("2001:db8::5/64"), netip.MustParsePrefix("fd00::5/64")},
		}, []string{"wifi fd00::5"}},
		{"a unique local address behind IPv4", []uint64{radio, cable}, map[uint64][]netip.Prefix{
			radio: {netip.MustParsePrefix("fd00::5/64")},
			cable: {netip.MustParsePrefix("10.0.0.20/24")},
		}, []string{"ethernet 10.0.0.20", "wifi fd00::5"}},
		{"no private address", []uint64{radio}, map[uint64][]netip.Prefix{
			radio: {netip.MustParsePrefix("203.0.113.5/24")},
		}, nil},
		{"no way out", nil, addresses, nil},
	} {
		t.Run(machine.name, func(t *testing.T) {
			var carriers []netid.Carrier
			for _, luid := range machine.waysOut {
				carriers = append(carriers, netid.Carrier{Gateway: route.Gateway{LUID: luid}, Transport: transports[luid]})
			}
			var got []string
			for _, reachable := range reachableOn(carriers, machine.addresses) {
				got = append(got, string(reachable.Transport)+" "+reachable.Address.String())
			}
			if !slices.Equal(got, machine.want) {
				t.Errorf("named %v, want %v", got, machine.want)
			}
		})
	}
}
