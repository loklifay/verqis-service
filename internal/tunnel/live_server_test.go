package tunnel

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"verqis-service/internal/route"

	"verqis.local/wgextras"
)

func wgQuick(t *testing.T, address, obfuscation, mtu, allowed string) *wgConfig {
	t.Helper()
	config, err := parseWgQuick(fmt.Sprintf(`[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = %s
DNS = 1.1.1.1
MTU = %s
%s
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = %s
Endpoint = 203.0.113.7:51820
`, address, mtu, obfuscation, allowed), "verqis")
	if err != nil {
		t.Fatal(err)
	}
	return config
}

const (
	obfuscated = "Jc = 4\nJmin = 10\nJmax = 50\nH1 = 5\n"
	plain      = ""
	everywhere = "0.0.0.0/0, ::/0"
)

func TestAnotherServerKeepsTheAdapterOnlyInTheSameShape(t *testing.T) {
	running := wgQuick(t, "10.8.1.2/32", obfuscated, "1280", everywhere)
	unsized := wgQuick(t, "10.9.0.5/32", obfuscated, "1280", everywhere)
	unsized.Interface.MTU = 0
	unrouted := wgQuick(t, "10.9.0.5/32", obfuscated, "1280", everywhere)
	unrouted.Interface.TableOff = true
	twoPeers := wgQuick(t, "10.9.0.5/32", obfuscated, "1280", everywhere)
	twoPeers.Peers = append(twoPeers.Peers, twoPeers.Peers[0])
	for _, test := range []struct {
		name string
		next *wgConfig
		same bool
	}{
		{"another address", wgQuick(t, "10.9.0.5/32", obfuscated, "1280", everywhere), true},
		{"another MTU", wgQuick(t, "10.9.0.5/32", obfuscated, "1420", everywhere), true},
		{"an MTU left to the engine", unsized, true},
		{"a list of accepted addresses instead of the whole tunnel", wgQuick(t, "10.9.0.5/32", obfuscated, "1280", "10.0.0.0/8"), true},
		{"routes of its own instead of the tunnel service's", unrouted, false},
		{"two peers", twoPeers, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if same := sameShape(running, test.next); same != test.same {
				t.Errorf("the adapter stays: %v, want %v", same, test.same)
			}
		})
	}
}

func TestAServerWithoutTheOldObfuscationIsNotTakenLive(t *testing.T) {
	uapi := func(obfuscation string) string {
		lines, err := wgQuick(t, "10.8.1.2/32", obfuscation, "1280", everywhere).ToUAPI()
		if err != nil {
			t.Fatal(err)
		}
		return lines
	}

	if !keepsInterfaceKeys(uapi(obfuscated), uapi(obfuscated)) {
		t.Error("the same obfuscation was refused")
	}
	if !keepsInterfaceKeys(uapi(plain), uapi(obfuscated)) {
		t.Error("obfuscation added was refused: every key it needs is written")
	}
	if keepsInterfaceKeys(uapi(obfuscated), uapi(plain)) {
		t.Error("obfuscation dropped was taken, and the engine would keep the old one")
	}
}

// onServer is a session's config on a server naming [dns] and giving the
// tunnel [address], with [extra] keys of the session.
func onServer(dns, address, extra string) NameRouting {
	return routingOf([]byte(awgClientJSON(
		`"dns1": "1.1.1.1",`, `"dns1": "`+dns+`",`,
		`"client_ip": "10.8.1.2"`, `"client_ip": "`+address+`"`,
		`"config_version": 0,`, `"config_version": 0,`+extra,
	)))
}

const (
	lanBypass  = `"bypassLocalNetwork": true,`
	tunnelOnly = `"tunnelOnlyDns": true,`
	nameRule   = `"splitTunnelDefault": "tunnel", "domainRules": [{"kind": "zone", "value": "example.ru", "direction": "bypass"}],`
	siteList   = `"splitTunnelType": 2, "splitTunnelSites": ["198.51.100.0/24"],`
	plainNames = `"plainDnsNames": ["chatgpt.com"],`
	onSubnetA  = `"bypassLocalNetwork": true, "tunnelSubnets": ["10.8.1.0/24"], "keptResolvers": [],`
	onSubnetB  = `"bypassLocalNetwork": true, "tunnelSubnets": ["10.9.0.0/24"], "keptResolvers": [],`
)

func TestASessionLayingItsOwnFollowsAnotherServerOnlyWhereItStaysTheSame(t *testing.T) {
	for _, test := range []struct {
		name    string
		running NameRouting
		next    NameRouting
		follows bool
	}{
		{"the local network past the tunnel, other resolvers",
			onServer("1.1.1.1", "10.8.1.2", lanBypass), onServer("172.29.172.254", "10.9.0.5", lanBypass), true},
		{"the local network past the tunnel, another tunnel network",
			onServer("10.8.1.1", "10.8.1.2", onSubnetA), onServer("10.9.0.1", "10.9.0.5", onSubnetB), true},
		{"a list of sites, another address",
			onServer("1.1.1.1", "10.8.1.2", siteList), onServer("1.1.1.1", "10.9.0.5", siteList), true},
		{"a name rule, another address",
			onServer("1.1.1.1", "10.8.1.2", nameRule), onServer("8.8.8.8", "10.9.0.5", nameRule), true},
		{"a name rule, a server catching names in the open",
			onServer("1.1.1.1", "10.8.1.2", nameRule), onServer("1.1.1.1", "10.9.0.5", nameRule+plainNames), true},
		{"a name rule on a server naming no resolver",
			onServer("1.1.1.1", "10.8.1.2", nameRule),
			routingOf([]byte(awgClientJSON(`"dns1": "1.1.1.1",`, `"dns1": "",`, `"dns2": "1.0.0.1",`, `"dns2": "",`,
				`"config_version": 0,`, `"config_version": 0,`+nameRule))), false},
		{"a server leaving out the second family",
			onServer("1.1.1.1", "10.8.1.2", lanBypass),
			routingOf([]byte(awgClientJSON(`"allowed_ips": ["0.0.0.0/0", "::/0"]`, `"allowed_ips": ["0.0.0.0/0"]`,
				`"config_version": 0,`, `"config_version": 0,`+lanBypass))), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if follows := followsServer(test.running, test.next); follows != test.follows {
				t.Errorf("follows: %v, want %v", follows, test.follows)
			}
		})
	}
}

func TestThePrivateResolverOfAnotherServerMovesIntoTheTunnelRoutes(t *testing.T) {
	fresh, stale := route.Difference(
		onServer("1.1.1.1", "10.8.1.2", lanBypass).TunnelPrefixes,
		onServer("172.29.172.254", "10.9.0.5", lanBypass).TunnelPrefixes,
	)
	if want := []netip.Prefix{netip.MustParsePrefix("172.29.172.254/32")}; !slices.Equal(fresh, want) || len(stale) != 0 {
		t.Errorf("fresh %v, stale %v; want %v alone going in", fresh, stale, want)
	}
}

func TestTheTunnelNetworkOfAnotherServerMovesIntoTheTunnelRoutes(t *testing.T) {
	fresh, stale := route.Difference(
		onServer("10.8.1.1", "10.8.1.2", onSubnetA).TunnelPrefixes,
		onServer("10.9.0.1", "10.9.0.5", onSubnetB).TunnelPrefixes,
	)
	if want := []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}; !slices.Contains(fresh, want[0]) {
		t.Errorf("fresh %v; want %v going in", fresh, want)
	}
	if !slices.Contains(stale, netip.MustParsePrefix("10.8.1.0/24")) {
		t.Errorf("stale %v; want the first server's network taken out", stale)
	}
}

func TestTheResolverAndTheGuardMoveOnlyWithWhatTheyStandOn(t *testing.T) {
	for _, test := range []struct {
		name     string
		running  NameRouting
		next     NameRouting
		resolver bool
		guard    bool
	}{
		{"names, the same address and resolvers",
			onServer("1.1.1.1", "10.8.1.2", nameRule), onServer("1.1.1.1", "10.8.1.2", nameRule), false, false},
		{"names, another address",
			onServer("1.1.1.1", "10.8.1.2", nameRule), onServer("1.1.1.1", "10.9.0.5", nameRule), true, true},
		{"names, other resolvers",
			onServer("1.1.1.1", "10.8.1.2", nameRule), onServer("8.8.8.8", "10.8.1.2", nameRule), true, false},
		{"names, other names asked in the open",
			onServer("1.1.1.1", "10.8.1.2", nameRule), onServer("1.1.1.1", "10.8.1.2", nameRule+plainNames), true, false},
		{"the local network, other resolvers",
			onServer("1.1.1.1", "10.8.1.2", lanBypass), onServer("8.8.8.8", "10.9.0.5", lanBypass), true, true},
		{"the local network with names in the tunnel, other resolvers",
			onServer("1.1.1.1", "10.8.1.2", lanBypass+tunnelOnly), onServer("8.8.8.8", "10.9.0.5", lanBypass+tunnelOnly), false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if moves := resolverMoves(test.running, test.next); moves != test.resolver {
				t.Errorf("the resolver moves: %v, want %v", moves, test.resolver)
			}
			if moves := guardMoves(test.running, test.next); moves != test.guard {
				t.Errorf("the guard moves: %v, want %v", moves, test.guard)
			}
		})
	}
}

func TestTheNewServersAddressIsTheSessionsEndpoint(t *testing.T) {
	config := wgQuick(t, "10.8.1.2/32", plain, "1280", everywhere)

	if got, want := endpointOf(config), netip.MustParseAddrPort("203.0.113.7:51820"); got != want {
		t.Errorf("endpoint = %v, want %v", got, want)
	}
}

// refusingRoutes refuses the first [refusals] lays and records the routes it
// holds.
type refusingRoutes struct {
	refusals int
	laid     []netip.Prefix
}

func (r *refusingRoutes) SetRoutes(prefixes []netip.Prefix, _ uint32, _ func() bool) (int, error) {
	if r.refusals > 0 {
		r.refusals--
		return 0, errors.New("the route table refused")
	}
	r.laid = append(r.laid, prefixes...)
	return len(prefixes), nil
}

func (r *refusingRoutes) RemoveRoutes([]netip.Prefix, uint32) ([]netip.Prefix, error) {
	return nil, nil
}

func TestRoutesAnotherServerLaidOnlyPartlyAreLaidAgainByThemselves(t *testing.T) {
	added := netip.MustParsePrefix("198.51.100.0/24")
	next := NameRouting{TunnelPrefixes: []netip.Prefix{added}}
	controller := &Controller{generation: 1, routing: next}
	var waiting []func()
	controller.owedLays.Schedule = func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}
	routes := &refusingRoutes{refusals: 1}

	moved, err := controller.carryTunnelRoutes(1, routes, NameRouting{}, next)
	if err != nil || moved {
		t.Fatalf("a refused lay moved %v, %v", moved, err)
	}
	runRetries(&waiting)

	if !slices.Equal(routes.laid, []netip.Prefix{added}) {
		t.Errorf("laid %v again", routes.laid)
	}
	if controller.Snapshot().RoutesOwed {
		t.Error("the routes are still owed")
	}
}

// losingUAPI is a tunnel's UAPI that takes one change and drops the
// connection before it answers.
func losingUAPI(t *testing.T) (*uapiConnection, <-chan string) {
	t.Helper()
	ours, theirs := net.Pipe()
	t.Cleanup(func() { ours.Close() })
	taken := make(chan string, 1)
	go func() {
		defer theirs.Close()
		reader := bufio.NewReader(theirs)
		var request strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil || line == "\n" {
				break
			}
			request.WriteString(line)
		}
		taken <- request.String()
	}()
	return &uapiConnection{connection: ours, reader: bufio.NewReader(ours)}, taken
}

func serveQueued(t *testing.T, controller *Controller, generation int, uapi *uapiConnection) {
	t.Helper()
	waitFor(t, "a change queued", func() bool { return len(controller.uapiRequests) == 1 })
	controller.serveUAPIRequest(generation, uapi)
}

func TestAServerChangeWhoseAnswerWasLostPutsTheRunningServerBack(t *testing.T) {
	controller := &Controller{generation: 1, uapiRequests: make(chan *uapiRequest, 1), hopper: wgextras.NewHopper()}
	answered := make(chan error, 1)
	go func() {
		_, err := controller.swapServer(1, swap{was: "private_key=0a\n", lines: "private_key=0b\n"})
		answered <- err
	}()

	lost, applied := losingUAPI(t)
	serveQueued(t, controller, 1, lost)
	if request := <-applied; !strings.Contains(request, "private_key=0b") {
		t.Fatalf("the engine took %q, want the other server", request)
	}
	putBack, taken := answeringUAPI(t, 0)
	serveQueued(t, controller, 1, putBack)
	if request := <-taken; !strings.Contains(request, "private_key=0a") {
		t.Errorf("the engine took %q, want the running server back", request)
	}
	if err := <-answered; err == nil || errors.Is(err, errNotPutBack) {
		t.Errorf("swapServer = %v, want the change failed and undone", err)
	}
}

func TestAServerChangeTheEngineNeverTookLeavesTheRunningServerAlone(t *testing.T) {
	controller := &Controller{generation: 1, uapiRequests: make(chan *uapiRequest, 1), hopper: wgextras.NewHopper()}
	answered := make(chan error, 1)
	go func() {
		_, err := controller.swapServer(1, swap{was: "private_key=0a\n", lines: "private_key=0b\n"})
		answered <- err
	}()

	// The connection is past its session: the change never reaches the engine.
	serveQueued(t, controller, 2, &uapiConnection{})
	if err := <-answered; !errors.Is(err, errUAPIUnanswered) {
		t.Errorf("swapServer = %v, want the change unanswered", err)
	}
	if queued := len(controller.uapiRequests); queued != 0 {
		t.Errorf("%d changes queued after a change that never landed", queued)
	}
}

// Without name routing the session meets routes only where another server's
// move them, and its end forgets them all the same.
func TestTheEndOfASessionForgetsTheRoutesAnotherServerMoved(t *testing.T) {
	controller, err := NewController("verqis-service.exe")
	if err != nil {
		t.Fatal(err)
	}
	controller.generation = 2
	var forgotten []uint64
	controller.forgetRoutes = func(luid uint64) { forgotten = append(forgotten, luid) }

	controller.noteRoutesAdapter(1, 7)
	controller.noteRoutesAdapter(2, 9)
	controller.settle(StateDisconnected)

	if !slices.Equal(forgotten, []uint64{9}) {
		t.Errorf("forgot %v, want the adapter of the session's own move", forgotten)
	}
}
