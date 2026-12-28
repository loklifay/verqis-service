package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"verqis-service/internal/jsondoc"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
	"verqis-service/internal/netstate"
	"verqis-service/internal/parktest"
	"verqis-service/internal/within"
)

const chosenConfig = `{
	"sessionServerId": "home",
	"networkServers": [
		{"transport": "cellular", "config": {"sessionServerId": "mobile"}},
		{"transport": "wifi", "network": {"transport": "wifi", "subnet": "192.168.1.0/24", "gateway": "192.168.1.1"},
		 "config": {"sessionServerId": "flat"}}
	]
}`

func TestTheRulesOfAConfigAreRead(t *testing.T) {
	servers, ok := networkServersOf([]byte(chosenConfig))
	if !ok || len(servers.choices) != 2 {
		t.Fatalf("got %+v", servers)
	}
	if servers.baseWay.ServerID != "home" || servers.choices[0].ServerID != "mobile" {
		t.Fatalf("got base %q and %+v", servers.baseWay.ServerID, servers.choices[0])
	}
	if network := servers.choices[1].Network; network == nil || network.Transport != netid.TransportWiFi {
		t.Fatalf("the named network was lost: %+v", servers.choices[1])
	}
}

func TestAConfigRaisedForANetworkCarriesTheRulesOn(t *testing.T) {
	servers, _ := networkServersOf([]byte(chosenConfig))

	carried, ok := servers.carrying(servers.choices[0].Config)
	if !ok {
		t.Fatal("not carried")
	}
	again, ok := networkServersOf(carried)
	if !ok || len(again.choices) != 2 || again.baseWay.ServerID != "home" {
		t.Fatalf("the rules did not travel: %+v", again)
	}
	var document struct {
		ServerID string `json:"sessionServerId"`
	}
	if err := json.Unmarshal(carried, &document); err != nil || document.ServerID != "mobile" {
		t.Fatalf("the session is %q, %v", document.ServerID, err)
	}
}

func TestAConfigWithoutRulesHasNone(t *testing.T) {
	if _, ok := networkServersOf([]byte(`{"sessionServerId":"home"}`)); ok {
		t.Fatal("rules were found where there are none")
	}
}

func TestANewNetworkIsJudgedOnlyUnderAConfigNamingServers(t *testing.T) {
	for _, test := range []struct {
		name   string
		config string
		judged bool
	}{
		{"a server of a network", homeWithMobile, true},
		{"a base without rules", `{"sessionServerId": "mobile", "networkBase": {"sessionServerId": "home", "config": {}}}`, true},
		{"no rules", `{"sessionServerId": "home"}`, false},
		{"an empty list", `{"sessionServerId": "home", "networkServers": []}`, false},
		{"rules that do not read", `{"sessionServerId": "home", "networkServers": [{"transport": 1, "config": {}}]}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, _ := managerOnServers(t, test.config)
			manager.switchServerAfter(time.Hour)

			manager.scheduleServerSwitch()

			manager.mutex.Lock()
			defer manager.mutex.Unlock()
			if judged := manager.serverSwitch != nil; judged != test.judged {
				t.Errorf("a judgement is due: %v, want %v", judged, test.judged)
			}
		})
	}
}

func TestTheServerOfANetworkIsTakenAsAnotherServerWhileUp(t *testing.T) {
	server := func(host string) string {
		return fmt.Sprintf(`{"protocol": "xray", "hostName": %q, "sessionServerId": %q,
			"xray_config_data": {"config": %q}}`, host, host, host)
	}
	running := fmt.Sprintf(`{"protocol": "xray", "hostName": "home", "sessionServerId": "home",
		"xray_config_data": {"config": "home"},
		"networkServers": [{"transport": "cellular", "config": %s}]}`, server("mobile"))
	servers, _ := networkServersOf([]byte(running))

	carried, _ := servers.carrying(servers.choices[0].Config)
	change, live := liveChangeBetween(mustDecode(t, []byte(running)), mustDecode(t, carried))
	if !live || change != (liveChange{server: true, document: true}) {
		t.Fatalf("got %+v, %v", change, live)
	}
	back, _ := servers.carrying(servers.base)
	if _, live := liveChangeBetween(mustDecode(t, carried), mustDecode(t, back)); !live {
		t.Fatal("the way back to the base is not taken while up")
	}
}

// managerOnServers runs [config] on a cellular network and catches what a
// restart raises instead of starting an engine.
func managerOnServers(t *testing.T, config string) (*Manager, chan []byte) {
	t.Helper()
	manager, _ := managerUnderTunnel(t, netid.Fingerprint{Transport: netid.TransportCellular})
	manager.config = []byte(config)
	raised := make(chan []byte, 4)
	manager.startUnattended = func(raw []byte, _ startOrigin, _ int) error {
		raised <- raw
		return nil
	}
	t.Cleanup(manager.dropServerSwitch)
	return manager, raised
}

func serverRaised(t *testing.T, raised chan []byte) []byte {
	t.Helper()
	select {
	case raw := <-raised:
		return raw
	case <-time.After(5 * time.Second):
		t.Fatal("no session was raised")
		return nil
	}
}

const homeWithMobile = `{"protocol": "openvpn", "sessionServerId": "home",
	"networkServers": [{"transport": "cellular", "config": {"protocol": "openvpn", "sessionServerId": "mobile"}}]}`

func TestAMoveRefusedForNowKeepsTheSessionWhereItIsAndIsAskedAgain(t *testing.T) {
	manager, raised := managerOnServers(t, homeWithMobile)
	manager.mutex.Lock()
	manager.pacing.take(time.Now(), false)
	manager.mutex.Unlock()

	manager.switchServerHere()

	if got := manager.Snapshot().Session.ServerID; got != "home" {
		t.Errorf("the status names %q while the tunnel is still on home", got)
	}
	manager.mutex.Lock()
	asked := manager.serverSwitch != nil
	manager.pacing.forget()
	manager.mutex.Unlock()
	if !asked {
		t.Fatal("the refused move was not asked again")
	}

	manager.switchServerHere()

	if got := sessionIdentityOf(serverRaised(t, raised)).ServerID; got != "mobile" {
		t.Errorf("the move raised %q, want mobile", got)
	}
}

const homeWithRoad = `{"protocol": "openvpn", "sessionServerId": "home", "sessionContainer": "awg",
	"networkServers": [{"transport": "cellular", "container": "xray",
		"config": {"protocol": "openvpn", "sessionServerId": "home", "sessionContainer": "xray"}}]}`

func TestAContainerNamedForANetworkIsRaisedThereAndTheOldOneBackHome(t *testing.T) {
	manager, raised := managerOnServers(t, homeWithRoad)

	manager.switchServerHere()

	road := serverRaised(t, raised)
	if got := sessionIdentityOf(road); got.Container != "xray" || got.Base.Container != "awg" || !got.MovedByNetwork {
		t.Fatalf("on the road the session is %+v", got)
	}
	manager, raised = managerOnServers(t, string(road))
	manager.switchServerHere()
	select {
	case again := <-raised:
		t.Fatalf("the same network raised it again: %s", again)
	default:
	}

	manager.mutex.Lock()
	manager.network = netid.Network{Fingerprint: netid.Fingerprint{Transport: netid.TransportWiFi, Subnet: "192.168.1.0/24"}}
	manager.mutex.Unlock()
	manager.switchServerHere()

	home := serverRaised(t, raised)
	if got := sessionIdentityOf(home); got.Container != "awg" || got.Base != (netrules.Way{}) || !got.MovedByNetwork {
		t.Errorf("back home the session is %+v", got)
	}
}

func TestAContainerThatDidNotAnswerIsTriedAgainOnlyPastAnotherNetwork(t *testing.T) {
	manager, raised := managerOnServers(t, homeWithRoad)
	fallback, _ := jsondoc.Decode([]byte(homeWithRoad))
	fallback["passedWays"] = map[string]any{"network": map[string]any{"transport": "cellular"}, "containers": []string{"xray"}}
	manager.config, _ = json.Marshal(fallback)
	move := func(network netid.Fingerprint) {
		manager.mutex.Lock()
		manager.network = netid.Network{Fingerprint: network}
		manager.mutex.Unlock()
		manager.switchServerHere()
	}

	move(netid.Fingerprint{Transport: netid.TransportCellular})
	move(netid.Fingerprint{Transport: netid.TransportWiFi, Subnet: "192.168.1.0/24"})
	select {
	case raw := <-raised:
		t.Fatalf("%q was raised", sessionIdentityOf(raw).Container)
	default:
	}

	move(netid.Fingerprint{Transport: netid.TransportCellular})
	if got := sessionIdentityOf(serverRaised(t, raised)).Container; got != "xray" {
		t.Errorf("back on the road %q was raised, want xray", got)
	}
}

func TestALiveChangeOfTheContainerANetworkNamedKeepsTheOneItLeft(t *testing.T) {
	on := func(container string, extra string) map[string]any {
		return mustDecode(t, fmt.Appendf(nil, `{"sessionServerId": "home", "sessionContainer": %q,
			"networkServers": [{"transport": "cellular"}]%s}`, container, extra))
	}
	const base = `, "networkBase": {"sessionServerId": "home", "config": {"sessionServerId": "home", "sessionContainer": "awg"}}`
	for name, test := range map[string]struct {
		next string
		kept bool
	}{
		"an edit":                 {"xray", true},
		"the base chosen by hand": {"awg", false},
		"another one by hand":     {"wireguard", false},
	} {
		next := on(test.next, "")
		raw, _ := json.Marshal(next)
		kept := mustDecode(t, keptNetworkBase(on("xray", base), next, raw))["networkBase"] != nil
		if kept != test.kept {
			t.Errorf("%s: the base is kept: %v, want %v", name, kept, test.kept)
		}
	}
}

func TestTakingTheLastRuleAwayReturnsToTheBaseWithoutTheOldRules(t *testing.T) {
	manager, raised := managerOnServers(t, homeWithMobile)
	servers, _ := networkServersOf([]byte(homeWithMobile))
	carried, _ := servers.carrying(servers.choices[0].Config)
	manager.config = carried
	manager.returnWanted = true

	manager.SetNetworkServers(json.RawMessage(`[]`))

	back := serverRaised(t, raised)
	if got := sessionIdentityOf(back).ServerID; got != "home" {
		t.Fatalf("the return raised %q, want home", got)
	}
	if again, ok := networkServersOf(back); ok {
		t.Errorf("the base came back with the rules taken away: %+v", again)
	}
}

func TestRulesChangedWhereTheSessionStaysAreRememberedForTheReturn(t *testing.T) {
	manager, _ := managerOnServers(t, `{"protocol": "openvpn", "sessionServerId": "home"}`)
	manager.returnWanted = true

	if !manager.SetNetworkServers(json.RawMessage(
		`[{"transport": "wifi", "config": {"protocol": "openvpn", "sessionServerId": "flat"}}]`)) {
		t.Fatal("a live session did not take the rules")
	}

	servers, ok := networkServersOf(manager.lastSession.Load())
	if !ok || len(servers.choices) != 1 || servers.choices[0].ServerID != "flat" {
		t.Fatalf("the return would raise %+v, without the rule just given", servers)
	}
	if again, nested := networkServersOf(servers.base); nested {
		t.Errorf("the base carries rules of its own: %+v", again)
	}
}

// Between a stop and the next start no session holds the rules, and the
// window is told so rather than counting them handed.
func TestRulesWithNoSessionUpAreNotTaken(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	if manager.SetNetworkServers(json.RawMessage(
		`[{"transport": "wifi", "config": {"protocol": "awg", "sessionServerId": "flat"}}]`)) {
		t.Error("rules with no session up were said taken")
	}
}

func TestRulesChangedDuringALiveChangeLeaveItTaken(t *testing.T) {
	backend := &taking{standing: standing{state: StateConnected}, entered: make(chan struct{}), held: make(chan struct{})}
	manager := liveManager(t, backend, liveConfig(bankOnly, "1", noRules, "1280", "a"))
	t.Cleanup(manager.dropServerSwitch)

	answered := make(chan bool)
	go func() {
		taken, _ := applied(manager.Reconfigure(liveConfig(bankOnly, "1", oneRule, "1280", "b")))
		answered <- taken
	}()
	within.Receive(t, backend.entered, "the backend taking the change")
	published := make(chan struct{})
	go func() {
		defer close(published)
		manager.SetNetworkServers(json.RawMessage(
			`[{"transport": "wifi", "config": {"protocol": "awg", "sessionServerId": "flat"}}]`))
	}()
	select {
	case <-published:
	case <-time.After(100 * time.Millisecond):
	}
	close(backend.held)
	if !within.Receive(t, answered, "the answer to the change") {
		t.Fatal("a change the backend took was disowned")
	}
	within.Receive(t, published, "the network servers being published")

	if digest := manager.Snapshot().Session.ConfigDigest; digest != "b" {
		t.Errorf("the session names digest %q, want b", digest)
	}
	manager.mutex.Lock()
	config := manager.config
	manager.mutex.Unlock()
	if servers, ok := networkServersOf(config); !ok || len(servers.choices) != 1 {
		t.Errorf("the rules were lost: %+v", servers)
	}
}

func TestRulesWaitingPastAStopAreNotGivenToTheNextSession(t *testing.T) {
	manager := liveManager(t, &standing{state: StateConnected}, liveConfig(bankOnly, "1", noRules, "1280", "a"))
	manager.reconfiguring.Lock()
	var taken bool
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		taken = manager.SetNetworkServers(json.RawMessage(
			`[{"transport": "wifi", "config": {"protocol": "awg", "sessionServerId": "flat"}}]`))
	}()
	parktest.Wait(t, "(*Manager).SetNetworkServers(", answered)
	next := liveConfig(bankOnly, "1", noRules, "1280", "next")
	manager.mutex.Lock()
	manager.supersedeLocked()
	manager.config = next
	manager.mutex.Unlock()
	manager.reconfiguring.Unlock()

	within.Receive(t, answered, "the answer to the rules")
	if taken {
		t.Error("the rules of the session before were said taken")
	}
	manager.mutex.Lock()
	config := manager.config
	manager.mutex.Unlock()
	if !bytes.Equal(config, next) {
		t.Errorf("the next session was given the rules of the one before: %s", config)
	}
}

func TestAMoveWorkedOutFromAConfigTheSessionLeftIsNotTaken(t *testing.T) {
	backend := &taking{standing: standing{state: StateConnected}, entered: make(chan struct{}), held: make(chan struct{})}
	close(backend.held)
	manager := liveManager(t, backend, liveConfig(bankOnly, "1", noRules, "1280", "b"))

	taken, err := applied(manager.reconfigureFrom(&workedOut{config: liveConfig(bankOnly, "1", noRules, "1280", "a")},
		liveConfig(bankOnly, "1", oneRule, "1280", "c")))
	if err != nil || taken {
		t.Fatalf("a stale move was taken: %v, %v", taken, err)
	}
	if backend.calls != 0 {
		t.Errorf("the backend was given a stale move")
	}
}

// leavingTheNetwork is [backend] that moves the machine to [to] on the
// manager's second look at it, after the move was worked out.
type leavingTheNetwork struct {
	backend
	manager *Manager
	to      netid.Fingerprint
	looks   atomic.Int32
}

func (b *leavingTheNetwork) Snapshot() Snapshot {
	if b.looks.Add(1) == 2 {
		b.manager.mutex.Lock()
		b.manager.network = netid.Network{Fingerprint: b.to}
		b.manager.mutex.Unlock()
	}
	return b.backend.Snapshot()
}

func TestAMoveWorkedOutOnANetworkTheMachineLeftIsNotTaken(t *testing.T) {
	server := func(host string) string {
		return fmt.Sprintf(`{"protocol": "xray", "hostName": %q, "sessionServerId": %q,
			"xray_config_data": {"config": %q}}`, host, host, host)
	}
	live := fmt.Sprintf(`{"protocol": "xray", "hostName": "home", "sessionServerId": "home",
		"xray_config_data": {"config": "home"},
		"networkServers": [{"transport": "cellular", "config": %s}]}`, server("mobile"))
	for _, test := range []struct {
		name    string
		config  string
		running backend
	}{
		{"while up", live, &taking{standing: standing{state: StateConnected}, entered: make(chan struct{}), held: make(chan struct{})}},
		{"down and up", homeWithMobile, newStandingBackend(StateConnected)},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, raised := managerOnServers(t, test.config)
			if taking, ok := test.running.(*taking); ok {
				close(taking.held)
			}
			manager.active = &leavingTheNetwork{backend: test.running, manager: manager, to: trustedNetwork}

			manager.switchServerHere()

			if taking, ok := test.running.(*taking); ok {
				taking.mutex.Lock()
				calls := taking.calls
				taking.mutex.Unlock()
				if calls != 0 {
					t.Error("the session took the server of the network it left")
				}
			}
			select {
			case raw := <-raised:
				t.Errorf("%q was raised on the network the machine moved to", sessionIdentityOf(raw).ServerID)
			case <-time.After(100 * time.Millisecond):
			}
			manager.mutex.Lock()
			config := manager.config
			manager.mutex.Unlock()
			if got := sessionIdentityOf(config).ServerID; got != "home" {
				t.Errorf("the session is on %q, want it left on home", got)
			}
		})
	}
}

// holdingTheRules is [backend] that a hand holds the rules over on the
// manager's second look at it, after the move was worked out.
type holdingTheRules struct {
	backend
	manager *Manager
	looks   atomic.Int32
}

func (b *holdingTheRules) Snapshot() Snapshot {
	if b.looks.Add(1) == 2 {
		b.manager.HoldNetworkRules()
	}
	return b.backend.Snapshot()
}

func TestAMoveWorkedOutBeforeAHandHeldTheRulesIsNotTaken(t *testing.T) {
	server := func(host string) string {
		return fmt.Sprintf(`{"protocol": "xray", "hostName": %q, "sessionServerId": %q,
			"xray_config_data": {"config": %q}}`, host, host, host)
	}
	live := fmt.Sprintf(`{"protocol": "xray", "hostName": "home", "sessionServerId": "home",
		"xray_config_data": {"config": "home"},
		"networkServers": [{"transport": "cellular", "config": %s}]}`, server("mobile"))
	for _, test := range []struct {
		name    string
		config  string
		running backend
	}{
		{"while up", live, &taking{standing: standing{state: StateConnected}, entered: make(chan struct{}), held: make(chan struct{})}},
		{"down and up", homeWithMobile, newStandingBackend(StateConnected)},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, raised := managerOnServers(t, test.config)
			if taking, ok := test.running.(*taking); ok {
				close(taking.held)
			}
			manager.active = &holdingTheRules{backend: test.running, manager: manager}

			manager.switchServerHere()

			if taking, ok := test.running.(*taking); ok {
				taking.mutex.Lock()
				calls := taking.calls
				taking.mutex.Unlock()
				if calls != 0 {
					t.Error("the session took the server of a network a hand held the rules on")
				}
			}
			select {
			case raw := <-raised:
				t.Errorf("%q was raised past the hand", sessionIdentityOf(raw).ServerID)
			case <-time.After(100 * time.Millisecond):
			}
			manager.mutex.Lock()
			config := manager.config
			manager.mutex.Unlock()
			if got := sessionIdentityOf(config).ServerID; got != "home" {
				t.Errorf("the session is on %q, want it left on home", got)
			}
		})
	}
}

func managerBehindAPortal(t *testing.T) (*Manager, chan startOrigin) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	standIn(manager, otherNetwork)
	manager.settleNetwork()
	manager.config = []byte(sampleConfig)
	session := &standing{state: StateConnected}
	manager.active = session
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	manager.actOnPortal(netstate.Portal, manager.askingAboutPortal())
	if state := session.Snapshot().State; state != StateDisconnected {
		t.Fatalf("the session behind the sign-in page is %v", state)
	}
	return manager, raised
}

// lookedAt is a session whose first look waits for [resume].
type lookedAt struct {
	standing
	once           atomic.Bool
	looked, resume chan struct{}
}

func (b *lookedAt) Snapshot() Snapshot {
	if b.once.CompareAndSwap(false, true) {
		close(b.looked)
		<-b.resume
	}
	return b.standing.Snapshot()
}

// A mode in force between the look at it and the lowering would see the tunnel
// go down under a kill switch that keeps it up.
func TestAKillSwitchChosenWhileASignInPageIsWeighedWaitsForTheVerdict(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.config = []byte(sampleConfig)
	session := &lookedAt{
		standing: standing{state: StateConnected}, looked: make(chan struct{}), resume: make(chan struct{}),
	}
	manager.active = session
	asked := manager.askingAboutPortal()

	weighed := make(chan struct{})
	go func() {
		defer close(weighed)
		manager.actOnPortal(netstate.Portal, asked)
	}()
	within.Receive(t, session.looked, "the look at the mode")
	// Held from here on, it stops the weighing after its look at the mode.
	manager.mutex.Lock()
	close(session.resume)
	parktest.Wait(t, "(*Manager).actOnPortal(", weighed)
	chosen := make(chan struct{})
	go func() {
		defer close(chosen)
		if err := manager.SetKillSwitch(string(killswitch.Strict), nil, nil); err != nil {
			t.Errorf("the mode was refused: %v", err)
		}
	}()
	parktest.Wait(t, "(*Manager).SetKillSwitch(", chosen)
	meanwhile, _ := manager.killSwitch.Choice()
	manager.mutex.Unlock()
	within.Receive(t, weighed, "the sign-in page being weighed")
	within.Receive(t, chosen, "the kill switch being chosen")

	if meanwhile != killswitch.Off {
		t.Errorf("the mode was %v before the sign-in page lowered the tunnel", meanwhile)
	}
	if mode, _ := manager.killSwitch.Choice(); mode != killswitch.Strict {
		t.Errorf("the mode chosen meanwhile is %v, want strict", mode)
	}
}

func TestAKillSwitchKeepsTheTunnelUpBehindASignInPage(t *testing.T) {
	for _, mode := range []killswitch.Mode{killswitch.Soft, killswitch.Strict} {
		t.Run(string(mode), func(t *testing.T) {
			manager, _ := managerWithOwnStores(t)
			manager.config = []byte(sampleConfig)
			session := &standing{state: StateConnected}
			manager.active = session
			if err := manager.SetKillSwitch(string(mode), nil, nil); err != nil {
				t.Fatalf("the mode was refused: %v", err)
			}

			manager.actOnPortal(netstate.Portal, manager.askingAboutPortal())

			if state := session.Snapshot().State; state != StateConnected {
				t.Errorf("the session is %v, want it left up", state)
			}
		})
	}
}

func TestAPassedSignInPageRaisesTheTunnelOnce(t *testing.T) {
	manager, raised := managerBehindAPortal(t)

	manager.actOnPortal(netstate.Validated, manager.askingAboutPortal())
	manager.actOnPortal(netstate.Validated, manager.askingAboutPortal())

	expectRaised(t, raised, originRule)
	expectNothingRaised(t, raised)
}

func TestAStopBehindASignInPageKeepsTheTunnelDownPastIt(t *testing.T) {
	manager, raised := managerBehindAPortal(t)

	manager.Stop(false)
	manager.actOnPortal(netstate.Validated, manager.askingAboutPortal())

	expectNothingRaised(t, raised)
}

var connectElsewhere = netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}, Connect: true}

var networkPastThePortal = netid.Fingerprint{
	Transport: netid.TransportWiFi,
	Subnet:    "172.20.10.0/28",
	Gateway:   "172.20.10.1",
}

func TestARuleLeavesTheTunnelDownUntilTheSignInPageIsPassed(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run(fmt.Sprintf("stopped by hand %v", stopped), func(t *testing.T) {
			manager, raised := managerBehindAPortal(t)

			stateRules(manager, connectElsewhere)
			manager.onNetworkSettled()
			expectNothingRaised(t, raised)

			if stopped {
				manager.Stop(false)
			}
			manager.actOnPortal(netstate.Validated, manager.askingAboutPortal())
			if !stopped {
				expectRaised(t, raised, originRule)
			}
			expectNothingRaised(t, raised)
		})
	}
}

func TestARuleRaisesTheTunnelWhereTheSignInPageWasLeftBehind(t *testing.T) {
	manager, raised := managerBehindAPortal(t)
	manager.rules.SetRules(connectElsewhere)
	manager.startUnattended = func(raw []byte, origin startOrigin, token int) error {
		_, err := manager.beginStart(&standing{}, termsOf(raw), origin, token)
		raised <- origin
		return err
	}
	standIn(manager, networkPastThePortal)

	manager.onNetworkSettled()

	expectRaised(t, raised, originRule)
	if manager.Snapshot().DownForPortal {
		t.Error("the session raised elsewhere still waits for the page")
	}
}

func TestATrustedNetworkEndsTheWaitForASignInPage(t *testing.T) {
	manager, raised := managerBehindAPortal(t)
	manager.rules.SetRules(connectElsewhere)
	standIn(manager, trustedNetwork)

	manager.onNetworkSettled()
	manager.actOnPortal(netstate.Validated, manager.askingAboutPortal())
	expectNothingRaised(t, raised)

	standIn(manager, otherNetwork)
	manager.onNetworkSettled()
	expectRaised(t, raised, originRule)
}

const waitingWithServers = `{"protocol": "awg", "hostName": "198.51.100.7", "awg_config_data": {},
	"waitForNetwork": true, "sessionServerId": "home",
	"networkServers": [{"transport": "cellular", "config": {"protocol": "awg", "sessionServerId": "mobile"}}]}`

func TestServersOfNetworksChangedWhileTheStartWaitsAreRaisedWithIt(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	raised := make(chan []byte, 4)
	manager.startUnattended = func(raw []byte, _ startOrigin, _ int) error {
		raised <- raw
		return nil
	}
	if err := manager.start([]byte(waitingWithServers), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}

	manager.SetNetworkServers(json.RawMessage(
		`[{"transport": "wifi", "config": {"protocol": "awg", "sessionServerId": "flat"}}]`))
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()

	select {
	case raw := <-raised:
		if servers, ok := networkServersOf(raw); !ok || len(servers.choices) != 1 || servers.choices[0].ServerID != "flat" {
			t.Errorf("the start raised the servers it was held with: %s", raw)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the start was not raised once the network arrived")
	}
}

func TestAnAnswerAboutAStoppedSessionLeavesTheNextOneUp(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	asking, answer := make(chan struct{}), make(chan struct{})
	var asked atomic.Int32
	manager.readReachability = func(uint64) netstate.State {
		if asked.Add(1) == 1 {
			close(asking)
			<-answer
		}
		return netstate.Portal
	}
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		manager.checkReachability()
	}()
	within.Receive(t, asking, "the look at the network")

	manager.Stop(false)
	next := &standing{state: StateConnected}
	manager.mutex.Lock()
	manager.active = next
	manager.sessions++
	manager.mutex.Unlock()
	close(answer)
	within.Receive(t, checked, "the check of the network returning")

	if state := next.Snapshot().State; state != StateConnected {
		t.Errorf("the next session is %v after an answer about the one before", state)
	}
	manager.mutex.Lock()
	down := manager.downForPortal
	manager.mutex.Unlock()
	if down {
		t.Error("the next session is held down for a page the one before was asked about")
	}
}

// pastThePortal is the return a passed sign-in page decides, for
// [Manager.returnPastPortal].
func pastThePortal(manager *Manager) ([]byte, int, int) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	return manager.passPortalLocked()
}

func TestAReturnPastASignInPageRefusedForNowIsTriedAgain(t *testing.T) {
	manager, raised := managerBehindAPortal(t)
	var tries atomic.Int32
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		if tries.Add(1) == 1 {
			return errors.New("the name of the server did not resolve")
		}
		raised <- origin
		return nil
	}
	manager.readReachability = func(uint64) netstate.State { return netstate.Validated }
	raw, token, ticket := pastThePortal(manager)

	manager.returnPastPortal(raw, token, ticket, time.Millisecond)

	expectRaised(t, raised, originRule)
}

func TestAnAskedStartThatFailedEndsTheReturnPastASignInPage(t *testing.T) {
	manager, raised := managerBehindAPortal(t)
	var tries atomic.Int32
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		if tries.Add(1) == 1 {
			raised <- origin
			if err := manager.Start([]byte("{}")); err == nil {
				t.Error("the asked start of a broken config went through")
			}
		}
		return errors.New("the name of the server did not resolve")
	}
	manager.readReachability = func(uint64) netstate.State { return netstate.Validated }
	raw, token, ticket := pastThePortal(manager)
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.returnPastPortal(raw, token, ticket, time.Millisecond)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("the return raised its session %d times past the asked start", tries.Load())
	}
	expectRaised(t, raised, originRule)
	if tries.Load() != 1 {
		t.Errorf("the session the return was for was raised %d times", tries.Load())
	}
}

// The return is decided when the page is passed, and the session it would
// raise must not come up over an asked start that arrived before the first try,
// even one that failed.
func TestAnAskedStartBeforeTheFirstTryEndsTheReturnPastASignInPage(t *testing.T) {
	manager, raised := managerBehindAPortal(t)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	manager.readReachability = func(uint64) netstate.State { return netstate.Validated }
	raw, token, ticket := pastThePortal(manager)
	if err := manager.Start([]byte("{}")); err == nil {
		t.Error("the asked start of a broken config went through")
	}

	manager.returnPastPortal(raw, token, ticket, time.Millisecond)

	expectNothingRaised(t, raised)
}

// A start asked for between the return's look and its claim keeps the
// session the return was for from claiming the tunnel over it.
func TestAnAskedStartBeforeTheClaimEndsTheReturnPastASignInPage(t *testing.T) {
	manager, _ := managerBehindAPortal(t)
	claimed := make(chan error, 1)
	manager.startUnattended = func(raw []byte, origin startOrigin, token int) error {
		if err := manager.Start([]byte("{}")); err == nil {
			t.Error("the asked start of a broken config went through")
		}
		_, err := manager.beginStart(&standing{}, termsOf(raw), origin, token)
		claimed <- err
		return err
	}
	raw, token, ticket := pastThePortal(manager)

	manager.returnPastPortal(raw, token, ticket, time.Hour)

	if err := within.Receive(t, claimed, "the return's claim"); !errors.Is(err, errSuperseded) {
		t.Errorf("the return claimed the tunnel past the asked start: %v", err)
	}
}

func TestAnAskedStartDuringTheLookAtTheNetworkKeepsTheReturnFromWaitingAgain(t *testing.T) {
	manager, _ := managerBehindAPortal(t)
	manager.startUnattended = func([]byte, startOrigin, int) error {
		return errors.New("the name of the server did not resolve")
	}
	looking := make(chan struct{})
	answer := make(chan struct{})
	manager.readReachability = func(uint64) netstate.State {
		close(looking)
		<-answer
		return netstate.Portal
	}
	raw, token, ticket := pastThePortal(manager)
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.returnPastPortal(raw, token, ticket, time.Millisecond)
	}()
	within.Receive(t, looking, "the look at the network")
	if err := manager.Start([]byte("{}")); err == nil {
		t.Error("the asked start of a broken config went through")
	}
	close(answer)
	within.Receive(t, done, "the return past the portal ending")

	manager.mutex.Lock()
	down := manager.downForPortal
	manager.mutex.Unlock()
	if down {
		t.Error("an answer read before the asked start held the tunnel down for the page again")
	}
}

func TestAReturnPastASignInPageWaitsAgainForANetworkThatStoppedCarrying(t *testing.T) {
	manager, _ := managerBehindAPortal(t)
	manager.startUnattended = func([]byte, startOrigin, int) error {
		return errors.New("the name of the server did not resolve")
	}
	manager.readReachability = func(uint64) netstate.State { return netstate.Portal }
	raw, token, ticket := pastThePortal(manager)

	manager.returnPastPortal(raw, token, ticket, time.Millisecond)

	manager.mutex.Lock()
	down := manager.downForPortal
	manager.mutex.Unlock()
	if !down {
		t.Error("the return was dropped instead of waiting for the network again")
	}
}

func TestAStopEndsTheReturnPastASignInPage(t *testing.T) {
	manager, raised := managerBehindAPortal(t)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return errors.New("the name of the server did not resolve")
	}
	raw, token, ticket := pastThePortal(manager)
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.returnPastPortal(raw, token, ticket, time.Hour)
	}()
	expectRaised(t, raised, originRule)

	manager.Stop(false)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the return outlived the stop")
	}
	expectNothingRaised(t, raised)
}

func TestATrustedNetworkEndsTheReturnPastASignInPageBetweenItsTries(t *testing.T) {
	manager, raised := managerBehindAPortal(t)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return errors.New("the name of the server did not resolve")
	}
	manager.rules.SetRules(connectElsewhere)
	raw, token, ticket := pastThePortal(manager)
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.returnPastPortal(raw, token, ticket, time.Hour)
	}()
	expectRaised(t, raised, originRule)

	manager.onNetworkSettled()
	expectNothingRaised(t, raised)
	standIn(manager, trustedNetwork)
	manager.onNetworkSettled()
	within.Receive(t, done, "the return ending in the trusted network")

	standIn(manager, otherNetwork)
	manager.onNetworkSettled()
	expectRaised(t, raised, originRule)
}

func TestALiveChangeOfTheServerANetworkChoseKeepsTheBaseItLeft(t *testing.T) {
	server := func(apps string, base bool) []byte {
		document, _ := jsondoc.Decode(liveConfig(apps, "1", noRules, "1280", "a"))
		document["sessionServerId"] = "flat"
		document["networkServers"] = json.RawMessage(`[{"transport": "wifi", "config": {"protocol": "awg", "sessionServerId": "flat"}}]`)
		if base {
			document["networkBase"] = map[string]any{
				"sessionServerId": "home",
				"config":          json.RawMessage(`{"protocol": "awg", "sessionServerId": "home"}`),
			}
		}
		raw, _ := json.Marshal(document)
		return raw
	}
	manager := liveManager(t, &standing{state: StateConnected}, server(bankOnly, true))
	t.Cleanup(manager.dropServerSwitch)

	if taken, err := applied(manager.Reconfigure(server(chatOnly, false))); err != nil || !taken {
		t.Fatalf("the change was not taken: %v, %v", taken, err)
	}
	manager.mutex.Lock()
	config := manager.config
	manager.mutex.Unlock()
	if servers, ok := networkServersOf(config); !ok || servers.baseWay.ServerID != "home" {
		t.Errorf("the session would go back to %q, not to the server it left", servers.baseWay.ServerID)
	}
}

func TestALiveChangeOfTheBaseItselfDropsItsOldCopy(t *testing.T) {
	server := func(apps string) []byte {
		document, _ := jsondoc.Decode(liveConfig(apps, "1", noRules, "1280", "a"))
		document["sessionServerId"] = "home"
		document["networkServers"] = json.RawMessage(`[{"transport": "wifi", "config": {"protocol": "awg", "sessionServerId": "flat"}}]`)
		raw, _ := json.Marshal(document)
		return raw
	}
	running, _ := withNetworkServers(server(bankOnly), []json.RawMessage{json.RawMessage(`{"transport": "wifi", "config": {"protocol": "awg", "sessionServerId": "flat"}}`)})
	manager := liveManager(t, &standing{state: StateConnected}, running)
	t.Cleanup(manager.dropServerSwitch)

	if taken, err := applied(manager.Reconfigure(server(chatOnly))); err != nil || !taken {
		t.Fatalf("the change was not taken: %v, %v", taken, err)
	}
	manager.mutex.Lock()
	config := manager.config
	manager.mutex.Unlock()
	servers, _ := networkServersOf(config)
	if apps := jsondoc.Texts(mustDecode(t, servers.base), "splitTunnelApps"); len(apps) != 1 || apps[0] != `C:\Chat\chat.exe` {
		t.Errorf("the way back raises the programs %q", apps)
	}
}

func TestTheStatusNamesTheBaseOnlyWhileTheSessionStandsElsewhere(t *testing.T) {
	servers, _ := networkServersOf([]byte(chosenConfig))
	away, _ := servers.carrying(servers.choices[0].Config)
	back, _ := withNetworkServers([]byte(`{"sessionServerId": "home"}`),
		[]json.RawMessage{json.RawMessage(`{"transport": "cellular", "config": {"sessionServerId": "mobile"}}`)})

	for name, raw := range map[string][]byte{"away": away, "back": back, "without rules": []byte(chosenConfig)} {
		want := map[string]string{"away": "home"}[name]
		if got := sessionIdentityOf(raw).Base.ServerID; got != want {
			t.Errorf("%s: the base is %q, want %q", name, got, want)
		}
	}
}

func TestTheStatusHandsTheTermsOfTheSessionBack(t *testing.T) {
	const terms = `{"anchorServerId":"home","answers":{"flat":42000},"endpointPort":51830}`
	for raw, want := range map[string]string{
		`{"sessionServerId": "flat", "sessionTerms": ` + terms + `}`: terms,
		`{"sessionServerId": "flat"}`:                                "",
		`{"sessionServerId": "flat", "sessionTerms": "odd"}`:         "",
	} {
		if got := sessionIdentityOf([]byte(raw)).Terms; got != want {
			t.Errorf("%s: the terms are %q, want %q", raw, got, want)
		}
	}
}

func TestALiveChangeBringingTheBaseAfreshReplacesTheOldCopy(t *testing.T) {
	base := func(apps string) []byte {
		return fmt.Appendf(nil, `{"protocol": "awg", "sessionServerId": "home", "splitTunnelApps": %s}`, apps)
	}
	server := func(apps string, base []byte) []byte {
		document, _ := jsondoc.Decode(liveConfig(apps, "1", noRules, "1280", "a"))
		document["sessionServerId"] = "flat"
		document["networkServers"] = json.RawMessage(`[{"transport": "wifi", "config": {"protocol": "awg", "sessionServerId": "flat"}}]`)
		document["networkBase"] = map[string]any{"sessionServerId": "home", "config": json.RawMessage(base)}
		raw, _ := json.Marshal(document)
		return raw
	}
	manager := liveManager(t, &standing{state: StateConnected}, server(bankOnly, base(bankOnly)))
	t.Cleanup(manager.dropServerSwitch)

	if taken, err := applied(manager.Reconfigure(server(chatOnly, base(chatOnly)))); err != nil || !taken {
		t.Fatalf("the change was not taken: %v, %v", taken, err)
	}
	manager.mutex.Lock()
	config := manager.config
	manager.mutex.Unlock()
	servers, _ := networkServersOf(config)
	if apps := jsondoc.Texts(mustDecode(t, servers.base), "splitTunnelApps"); servers.baseWay.ServerID != "home" || len(apps) != 1 || apps[0] != `C:\Chat\chat.exe` {
		t.Errorf("the way back raises %q with the programs %q", servers.baseWay.ServerID, apps)
	}
}

func mustDecode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	document, ok := jsondoc.Decode(raw)
	if !ok {
		t.Fatalf("not a document: %s", raw)
	}
	return document
}

// raisable is an engine that comes up with what it is given and whose stop
// takes as long as [slow] says.
type raisable struct {
	standing
	slow   bool
	raised chan string
}

func (r *raisable) Start(_ context.Context, raw []byte) error {
	r.set(StateConnected)
	r.raised <- sessionIdentityOf(raw).ServerID
	return nil
}

func (r *raisable) Stop() {
	if r.slow {
		r.set(StateDisconnecting)
		return
	}
	r.standing.Stop()
}

// managerRaising runs [engine] on [config] over [trustedNetwork].
func managerRaising(t *testing.T, config string, engine *raisable) *Manager {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	engine.raised = make(chan string, 4)
	manager.active = engine
	manager.config = []byte(config)
	manager.chooseBackend = func(string, ProxySession) (backend, error) { return engine, nil }
	standIn(manager, trustedNetwork)
	manager.settleNetwork()
	t.Cleanup(func() {
		waitFor(t, "the last raise over", func() bool { return !raising(manager) })
		manager.dropServerSwitch()
	})
	return manager
}

func raising(manager *Manager) bool {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	return manager.restarting || manager.raisingByRule
}

func expectServer(t *testing.T, engine *raisable, want string) {
	t.Helper()
	select {
	case got := <-engine.raised:
		if got != want {
			t.Fatalf("raised %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%q was not raised", want)
	}
}

// judgeDue waits for a judgement to be due and makes it at once.
func judgeDue(t *testing.T, manager *Manager) {
	t.Helper()
	waitFor(t, "a judgement of the network's server", func() bool {
		manager.mutex.Lock()
		due := manager.serverSwitch != nil
		manager.mutex.Unlock()
		return due && !raising(manager)
	})
	manager.dropServerSwitch()
	manager.mutex.Lock()
	manager.pacing.forget()
	manager.mutex.Unlock()
	manager.switchServerHere()
}

var cellularNetwork = netid.Fingerprint{Transport: netid.TransportCellular, Subnet: "10.64.0.0/16"}

func TestLeavingATrustedNetworkComesToTheServerOfTheNext(t *testing.T) {
	engine := &raisable{standing: standing{state: StateConnected}}
	manager := managerRaising(t, homeWithMobile, engine)
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
	standIn(manager, cellularNetwork)

	manager.onNetworkSettled()

	expectServer(t, engine, "home")
	judgeDue(t, manager)
	expectServer(t, engine, "mobile")
}

func TestAMoveWhileTheEngineIsSlowToStopComesToTheServerOfTheNetwork(t *testing.T) {
	engine := &raisable{standing: standing{state: StateConnected}, slow: true}
	manager := managerRaising(t, strings.Replace(homeWithMobile, "{", `{"reconnectOnNetworkChange": true, `, 1), engine)
	standIn(manager, cellularNetwork)
	manager.onNetworkSettled()
	waitFor(t, "the engine going down", func() bool { return engine.Snapshot().State == StateDisconnecting })

	// The judgement falls due before the engine is down.
	manager.dropServerSwitch()
	manager.switchServerHere()
	engine.mutex.Lock()
	engine.slow = false
	engine.mutex.Unlock()
	engine.set(StateDisconnected)
	manager.releaseWaiters()

	expectServer(t, engine, "home")
	judgeDue(t, manager)
	expectServer(t, engine, "mobile")
}

func TestASessionTheServiceRaisesIsNotJudgedPastAHandOrAStop(t *testing.T) {
	for name, hand := range map[string]func(*Manager){
		"a hand on the tunnel": (*Manager).HoldNetworkRules,
		"a stop":               func(m *Manager) { m.Stop(false) },
	} {
		t.Run(name, func(t *testing.T) {
			engine := &raisable{standing: standing{state: StateDisconnected}}
			manager := managerRaising(t, homeWithMobile, engine)
			standIn(manager, cellularNetwork)
			manager.settleNetwork()
			if err := manager.start([]byte(homeWithMobile), originRestart, manager.stopCount()); err != nil {
				t.Fatalf("the start was refused: %v", err)
			}
			expectServer(t, engine, "home")

			hand(manager)
			manager.switchServerHere()

			manager.mutex.Lock()
			defer manager.mutex.Unlock()
			if manager.serverSwitch != nil || manager.restarting {
				t.Error("the session is still moved to the server of the network")
			}
		})
	}
}

func TestWithNoNetworkTheSessionKeepsItsServer(t *testing.T) {
	manager, raised := managerOnServers(t, homeWithMobile)
	servers, _ := networkServersOf([]byte(homeWithMobile))
	manager.config, _ = servers.carrying(servers.choices[0].Config)
	standIn(manager, netid.Fingerprint{})
	manager.settleNetwork()

	manager.switchServerHere()

	select {
	case raw := <-raised:
		t.Errorf("%q was raised with no network", sessionIdentityOf(raw).ServerID)
	case <-time.After(100 * time.Millisecond):
	}
}
