package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsonstore"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
	"verqis-service/internal/route"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/within"

	"verqis.local/netkit/resolverprobe"
	"verqis.local/wgextras"
)

// managerWithOwnStores builds the service's manager with its files moved into a
// test directory and a kill switch that only records.
func managerWithOwnStores(t *testing.T) (*Manager, string) {
	t.Helper()
	return managerWithFilters(t, &recordingFilters{})
}

// managerWithFilters keeps every record in [t.TempDir] and lays the kill switch
// through [filters], so a test touches nothing the machine's own service keeps.
func managerWithFilters(t *testing.T, filters killswitch.Filters) (*Manager, string) {
	t.Helper()
	data := t.TempDir()
	return managerOver(t, data, filters), data
}

// managerOver is the service starting again over the records in [data].
func managerOver(t *testing.T, data string, filters killswitch.Filters) *Manager {
	t.Helper()
	manager, err := newManager("verqis-service.exe", data,
		func(*splittunnel.Manager) killswitch.Filters { return filters })
	if err != nil {
		t.Fatalf("could not build a manager: %v", err)
	}
	manager.forgetNetworks = nil
	t.Cleanup(manager.stopNetworkWatch)
	manager.RestoreNetworkRules()
	return manager
}

var trustedNetwork = netid.Fingerprint{
	Transport: netid.TransportWiFi,
	Subnet:    "192.168.1.0/24",
	Gateway:   "192.168.1.1",
}

func TestTheRulesAreWrittenDownAsTheyAreSet(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})

	restored, err := manager.rulesStore.Read()
	if err != nil {
		t.Fatalf("the rules would not read: %v", err)
	}
	if len(restored.Trusted) != 1 || restored.Trusted[0].Fingerprint != trustedNetwork {
		t.Errorf("what was written down is %v", restored.Trusted)
	}
	if got := manager.NetworkRules(); len(got.Trusted) != 1 {
		t.Errorf("the manager is carrying %v", got.Trusted)
	}
}

func TestTheRulesAreAnsweredBeforeASilentRouterIsAndJudgedAfter(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	asking, named := make(chan struct{}), make(chan struct{})
	manager.readNetwork = func(uint64) netid.Network {
		close(asking)
		<-named
		return netid.Network{Fingerprint: trustedNetwork}
	}
	rules := netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}}

	answered := make(chan struct{})
	go func() {
		defer close(answered)
		manager.SetNetworkRules(rules)
	}()
	within.Receive(t, asking, "the router being asked")
	within.Receive(t, answered, "the rules being answered")
	if stored, err := manager.rulesStore.Read(); err != nil || len(stored.Trusted) != 1 || manager.NetworkRules().Empty() {
		t.Errorf("answered with %+v stored, %v", stored, err)
	}
	if state := tunnel.Snapshot().State; state != StateConnected {
		t.Errorf("the tunnel is %v before the network is named", state)
	}

	close(named)
	waitFor(t, "the trusted network taking the tunnel down", func() bool {
		return tunnel.Snapshot().State == StateDisconnected
	})
}

func TestTheWatchLivesAsLongAsTheServiceDoes(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	if manager.watch != nil {
		t.Fatal("something is watching the network before the service started")
	}

	manager.WatchNetwork()
	if manager.watch == nil {
		t.Fatal("the network is not being watched")
	}

	stateRules(manager, netrules.Rules{})
	if manager.watch == nil {
		t.Error("forgetting the last rule stopped the watch")
	}

	manager.StopNetworkWatch()
	if manager.watch != nil {
		t.Error("the watch outlived the service")
	}
}

func TestTheCurrentNetworkIsAnsweredWithoutASingleRule(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	manager.WatchNetwork()

	// Only that the network was asked matters, not whether the machine has one.
	if manager.Snapshot().CurrentNetwork != manager.CurrentNetwork() {
		t.Error("the snapshot and the manager disagree about the network")
	}
}

func TestTheRememberedTunnelArrivesAndLeavesWithTheRules(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	manager.config = []byte(sampleConfig)
	remembered := lastSessionPath(data)

	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
	if _, err := os.Stat(remembered); err != nil {
		t.Fatalf("the tunnel a rule may have to raise was not remembered: %v", err)
	}

	stateRules(manager, netrules.Rules{})
	if _, err := os.Stat(remembered); !os.IsNotExist(err) {
		t.Errorf("the remembered tunnel outlived the last rule: %v", err)
	}
}

func TestTheRulesComeBackWithTheServiceAndSoDoesTheTunnel(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	manager.config = []byte(sampleConfig)
	stateRules(manager, netrules.Rules{
		Trusted: []netrules.Place{{Fingerprint: trustedNetwork}},
		Connect: true,
	})

	next := managerOver(t, data, &recordingFilters{})

	rules := next.NetworkRules()
	if len(rules.Trusted) != 1 || rules.Trusted[0].Fingerprint != trustedNetwork {
		t.Errorf("the restored rules are %v", rules.Trusted)
	}
	if !rules.Connect {
		t.Error("automatic connection did not come back with the rules")
	}
	if raw := next.lastSession.Load(); string(raw) != sampleConfig {
		t.Errorf("the remembered tunnel is %q", raw)
	}
}

// The watch starts behind the pipe, so a client may state its rules first.
// A read of the file from before them must not decide the first network.
func TestTheWatchDecidesOnTheRulesTheClientStatedFirst(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	stale := netrules.Rules{Trusted: []netrules.Place{{Fingerprint: otherNetwork}}}
	stateRules(manager, stale)
	next := managerOver(t, data, &recordingFilters{})

	stateRules(next, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
	if err := next.rulesStore.Save(stale); err != nil {
		t.Fatal(err)
	}
	next.WatchNetwork()

	if rules := next.NetworkRules(); len(rules.Trusted) != 1 || rules.Trusted[0].Fingerprint != trustedNetwork {
		t.Errorf("the watch decides on %v", rules.Trusted)
	}
}

func TestAServiceWithNoRulesDecidesNothing(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	manager.WatchNetwork()

	if !manager.NetworkRules().Empty() {
		t.Error("rules appeared from nowhere")
	}
	if manager.applyNetworkRules() {
		t.Error("something was done about a network no rule is about")
	}
}

func TestTheSnapshotCarriesWhatOnlyTheRulesKnow(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})

	if manager.Snapshot().DownByRule {
		t.Error("a tunnel nobody lowered is marked as held down")
	}

	if action := manager.rules.Decide(netid.Network{Fingerprint: trustedNetwork}, netrules.TunnelUp); action != netrules.Lower {
		t.Fatalf("action = %q, want lower", action)
	}
	if !manager.Snapshot().DownByRule {
		t.Error("the snapshot does not say a rule is holding the tunnel down")
	}
}

var otherNetwork = netid.Fingerprint{
	Transport: netid.TransportEthernet,
	Subnet:    "10.0.0.0/24",
	Gateway:   "10.0.0.1",
}

// standingBackend only reports a state, for the manager's decisions about a live
// tunnel.
type standingBackend struct {
	mutex   sync.Mutex
	state   State
	stopped chan struct{}
	roaming bool
	rebinds int
}

func newStandingBackend(state State) *standingBackend {
	return &standingBackend{state: state, stopped: make(chan struct{}, 1)}
}

func (b *standingBackend) Start(context.Context, []byte) error { return nil }

func (b *standingBackend) Stop() {
	b.mutex.Lock()
	b.state = StateDisconnected
	b.mutex.Unlock()
	select {
	case b.stopped <- struct{}{}:
	default:
	}
}

func (b *standingBackend) Snapshot() Snapshot {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return Snapshot{State: b.state}
}

func (b *standingBackend) Reset()              {}
func (b *standingBackend) adapterLUID() uint64 { return 0 }

func (b *standingBackend) ruleDestinations() []netip.Prefix { return nil }

func (b *standingBackend) killSwitchState() killswitch.TunnelState {
	return killswitch.TunnelState{}
}

func (b *standingBackend) serverEndpoint() netip.Addr          { return netip.Addr{} }
func (b *standingBackend) resolverActivity() dnsroute.Activity { return dnsroute.Activity{} }
func (b *standingBackend) resolverCounts() dnsroute.Counts     { return dnsroute.Counts{} }
func (b *standingBackend) handshakeHistory() HandshakeHistory  { return HandshakeHistory{} }
func (b *standingBackend) rebindToNetwork() {
	b.mutex.Lock()
	b.rebinds++
	b.mutex.Unlock()
}

func (b *standingBackend) roams() bool                 { return b.roaming }
func (b *standingBackend) setHopPlan(wgextras.HopPlan) {}
func (b *standingBackend) setCoverPlan(TrafficCover)   {}
func (b *standingBackend) raiseBeside(uint64)          {}
func (b *standingBackend) admitBeside() (func(), error) {
	return func() {}, nil
}
func (b *standingBackend) standAlone() {}
func (s *standingBackend) reconfigure(context.Context, []byte, liveChange) (LiveAnswer, error) {
	return LiveAnswer{}, nil
}

func (s *standingBackend) lookupInTunnel(context.Context, string, netip.AddrPort) (resolverprobe.Side, error) {
	return resolverprobe.Side{}, ErrCannotProbe
}

func (s *standingBackend) checkResolver(context.Context, netip.Addr, resolverprobe.Transport) (resolverprobe.Verdict, error) {
	return resolverprobe.Verdict{}, ErrCannotProbe
}

func (s *standingBackend) resolverAnswers(context.Context, netip.Addr, bool) (bool, error) {
	return false, ErrCannotProbe
}

func (s *standingBackend) explainRoute(string, []netip.Addr) (RouteAnswer, error) {
	return RouteAnswer{}, ErrNoRouteAnswer
}

// managerUnderTunnel holds a tunnel over a network the test picks, with a config
// nothing can raise, so a restart stops at the parser.
func managerUnderTunnel(t *testing.T, network netid.Fingerprint) (*Manager, *standingBackend) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	tunnel := newStandingBackend(StateConnected)
	manager.active = tunnel
	manager.config = []byte(`{"protocol":"openvpn","reconnectOnNetworkChange":true}`)
	manager.readNetwork = func(uint64) netid.Network { return netid.Network{Fingerprint: network} }
	manager.settleNetwork()
	return manager, tunnel
}

// stateRules is [Manager.SetNetworkRules] with the network judged on return.
func stateRules(manager *Manager, rules netrules.Rules) {
	if manager.putNetworkRules(rules) {
		manager.judgeByRules()
	}
}

func standIn(manager *Manager, network netid.Fingerprint) {
	manager.readNetwork = func(uint64) netid.Network { return netid.Network{Fingerprint: network} }
	manager.networkPresent = func(uint64) bool { return network.Known() }
}

func expectNoRestart(t *testing.T, manager *Manager, tunnel *standingBackend) {
	t.Helper()
	manager.mutex.Lock()
	restarted := !manager.pacing.at.IsZero()
	manager.mutex.Unlock()
	if restarted {
		t.Error("the tunnel was raised again")
	}
	select {
	case <-tunnel.stopped:
		t.Error("the tunnel was taken down")
	default:
	}
}

func TestATunnelIsNotRaisedAgainOverANetworkThatStayedPut(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)

	manager.onNetworkSettled()
	manager.onNetworkSettled()

	expectNoRestart(t, manager, tunnel)
}

func TestAWiFiNameComingAndGoingIsNoMoveButIsShown(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	named := netid.Network{Fingerprint: trustedNetwork, Name: "Home"}
	manager.readNetwork = func(uint64) netid.Network { return named }

	manager.onNetworkSettled()
	if name := manager.CurrentNetwork().Name; name != "Home" {
		t.Errorf("the network is named %q, want Home", name)
	}
	standIn(manager, trustedNetwork)
	manager.onNetworkSettled()

	expectNoRestart(t, manager, tunnel)
}

func TestATunnelIsRaisedAgainWhereTheMachineArrivedSomewhereElse(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	standIn(manager, otherNetwork)

	manager.onNetworkSettled()

	select {
	case <-tunnel.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel was not taken down to be raised over the new network")
	}
}

func (b *standingBackend) rebound() int {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.rebinds
}

func TestAMoveTheCooldownRefusesStillRebindsTheSession(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	manager.mutex.Lock()
	manager.pacing.take(time.Now(), false)
	manager.mutex.Unlock()
	standIn(manager, otherNetwork)

	manager.onNetworkSettled()

	select {
	case <-tunnel.stopped:
		t.Fatal("the cooldown let a second restart through")
	default:
	}
	if tunnel.rebound() != 1 {
		t.Errorf("rebound %d times, want once onto the new network", tunnel.rebound())
	}
}

func TestAMoveDuringARestartIsSettledWhenItEnds(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	manager.mutex.Lock()
	manager.restarting = true
	manager.mutex.Unlock()
	standIn(manager, otherNetwork)

	manager.onNetworkSettled()
	before := tunnel.rebound()
	manager.restartEnded()

	if after := tunnel.rebound(); after != before+1 {
		t.Errorf("rebound %d times after the restart ended, want once", after-before)
	}
	manager.mutex.Lock()
	owed := manager.movedDuring
	manager.mutex.Unlock()
	if owed {
		t.Error("the move is still owed after it was settled")
	}
}

func TestLosingTheNetworkRaisesNothing(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	standIn(manager, netid.Fingerprint{})

	manager.onNetworkSettled()

	expectNoRestart(t, manager, tunnel)
}

func TestAResumeRaisesATunnelThatCannotFollowItAlone(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)

	manager.Resumed()
	manager.onNetworkSettled()

	select {
	case <-tunnel.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel was not taken down to be raised after the resume")
	}
}

func TestTheSameNetworkComingBackLeavesATunnelThatFindsItsOwnWay(t *testing.T) {
	home := netid.Fingerprint{Transport: netid.TransportWiFi, Subnet: "192.168.1.0/24", Gateway: "192.168.1.1"}
	office := netid.Fingerprint{Transport: netid.TransportWiFi, Subnet: "10.0.0.0/24", Gateway: "10.0.0.1"}
	for _, entry := range []struct {
		name     string
		roaming  bool
		state    State
		back     netid.Fingerprint
		restarts bool
	}{
		{"home again", true, StateConnected, home, false},
		{"another network", true, StateConnected, office, true},
		{"home again, long silent", true, StateReconnecting, home, true},
		{"home again under an engine that holds connections", false, StateConnected, home, true},
	} {
		t.Run(entry.name, func(t *testing.T) {
			manager, tunnel := managerUnderTunnel(t, home)
			tunnel.roaming, tunnel.state = entry.roaming, entry.state

			standIn(manager, netid.Fingerprint{})
			manager.onNetworkSettled()
			expectNoRestart(t, manager, tunnel)
			standIn(manager, entry.back)
			manager.onNetworkSettled()

			manager.mutex.Lock()
			restarted := !manager.pacing.at.IsZero()
			manager.mutex.Unlock()
			if restarted != entry.restarts {
				t.Errorf("restarted = %v, want %v", restarted, entry.restarts)
			}
		})
	}
}

func TestAResumeLeavesATunnelThatFindsItsOwnWayBack(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	tunnel.roaming = true

	manager.Resumed()
	manager.onNetworkSettled()

	expectNoRestart(t, manager, tunnel)
}

func TestAResumeWithNothingUpIsNotOwedToTheNextTunnel(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	manager.active = nil

	manager.Resumed()
	manager.onNetworkSettled()
	manager.active = tunnel
	manager.onNetworkSettled()

	expectNoRestart(t, manager, tunnel)
}

func TestTheChoiceNotToReconnectHolds(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	manager.config = []byte(`{"protocol":"openvpn","reconnectOnNetworkChange":false}`)
	standIn(manager, otherNetwork)

	manager.onNetworkSettled()

	expectNoRestart(t, manager, tunnel)
}

func TestASessionIsRememberedForItsReturnWithoutARule(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	remembered := lastSessionPath(data)
	manager.config = []byte(sampleConfig)

	manager.returnWanted = true
	manager.rememberSession()
	if _, err := os.Stat(remembered); err != nil {
		t.Fatalf("a session wanted back was not remembered: %v", err)
	}

	manager.returnWanted = false
	manager.rememberSession()
	if _, err := os.Stat(remembered); !os.IsNotExist(err) {
		t.Errorf("the session outlived the intent to return it: %v", err)
	}
}

func TestASaveDecidedBeforeAStopDoesNotLandAfterIt(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	manager.config = []byte(sampleConfig)
	manager.returnWanted = true
	late := manager.decideSession()

	manager.Stop(false)
	manager.writeSession(late)

	next, _ := managerWithOwnStores(t)
	next.lastSession = newConfigStore(lastSessionPath(data))
	if raw := next.sessionToReturn(next.stopCount()); raw != nil {
		t.Errorf("a session stopped by hand came back after a restart: %q", raw)
	}
}

func TestAStopWhoseClearFailedIsSettledBeforeTheServiceCloses(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	remembered := lastSessionPath(data)
	manager.config = []byte(sampleConfig)
	manager.returnWanted = true
	manager.rememberSession()

	unblock := blockPath(t, remembered)
	manager.Stop(false)
	unblock()
	manager.Close()

	next, _ := managerWithOwnStores(t)
	next.lastSession = newConfigStore(remembered)
	if raw := next.sessionToReturn(next.stopCount()); raw != nil {
		t.Errorf("a session stopped by hand came back after the service closed: %q", raw)
	}
}

func TestStoppingByHandGivesUpTheReturn(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	remembered := lastSessionPath(data)
	manager.config = []byte(sampleConfig)
	manager.returnWanted = true
	manager.rememberSession()

	manager.Stop(false)

	if _, err := os.Stat(remembered); !os.IsNotExist(err) {
		t.Errorf("a tunnel stopped by hand is still remembered for return: %v", err)
	}
	manager.mutex.Lock()
	wanted := manager.returnWanted
	manager.mutex.Unlock()
	if wanted {
		t.Error("stopping by hand left the return intent standing")
	}
}

func TestPausingGivesUpTheReturn(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	remembered := lastSessionPath(data)
	manager.config = []byte(sampleConfig)
	manager.active = newStandingBackend(StateConnected)
	manager.returnWanted = true
	manager.rememberSession()

	if err := manager.Pause(time.Now().Add(time.Hour), false); err != nil {
		t.Fatalf("the pause was refused: %v", err)
	}
	t.Cleanup(manager.CancelPause)

	if _, err := os.Stat(remembered); !os.IsNotExist(err) {
		t.Errorf("a paused tunnel is still remembered for return: %v", err)
	}
}

func TestShuttingDownKeepsTheSessionForNextBoot(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	remembered := lastSessionPath(data)
	manager.config = []byte(sampleConfig)
	manager.active = newStandingBackend(StateConnected)
	manager.returnWanted = true
	manager.rememberSession()

	manager.StopForShutdown()

	if _, err := os.Stat(remembered); err != nil {
		t.Errorf("shutting down forgot the session it should raise next boot: %v", err)
	}
	manager.mutex.Lock()
	wanted := manager.returnWanted
	manager.mutex.Unlock()
	if !wanted {
		t.Error("shutting down gave up the return intent")
	}
}

func TestTheSessionComesBackAfterARestart(t *testing.T) {
	first, _ := managerWithOwnStores(t)
	first.config = []byte(sampleConfig)
	first.returnWanted = true
	first.rememberSession()

	next, _ := managerWithOwnStores(t)
	next.lastSession = first.lastSession
	if raw := next.sessionToReturn(next.stopCount()); string(raw) != sampleConfig {
		t.Errorf("the session to return is %q, want the last one", raw)
	}
}

func TestNoSessionReturnsWhereARuleIsInCharge(t *testing.T) {
	first, _ := managerWithOwnStores(t)
	first.config = []byte(sampleConfig)
	first.returnWanted = true
	first.rememberSession()

	next, _ := managerWithOwnStores(t)
	next.lastSession = first.lastSession
	next.rules.SetRules(netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
	if raw := next.sessionToReturn(next.stopCount()); raw != nil {
		t.Errorf("a rule is in charge, yet the session came back anyway: %q", raw)
	}
}

func TestNoSessionReturnsWhereReconnectIsOff(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	off := newConfigStore(lastSessionPath(data))
	if err := off.Save([]byte(`{"protocol":"awg","reconnectOnNetworkChange":false}`)); err != nil {
		t.Fatalf("could not write the session: %v", err)
	}
	manager.lastSession = off

	if raw := manager.sessionToReturn(manager.stopCount()); raw != nil {
		t.Errorf("a session that asked not to reconnect came back anyway: %q", raw)
	}
}

func TestNoSessionReturnsWhileOneIsAlreadyUp(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	manager.config = []byte(sampleConfig)
	manager.returnWanted = true
	manager.rememberSession()
	manager.active = newStandingBackend(StateConnected)

	if raw := manager.sessionToReturn(manager.stopCount()); raw != nil {
		t.Errorf("a session came back on top of one already up: %q", raw)
	}
}

// managerOwingAReturn remembers a session to return and hands unattended starts
// to the channel.
func managerOwingAReturn(t *testing.T) (*Manager, chan startOrigin) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	manager.config = []byte(sampleConfig)
	manager.returnWanted = true
	manager.rememberSession()
	manager.config = nil
	manager.returnWanted = false
	standIn(manager, otherNetwork)

	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	return manager, raised
}

func TestTheReturnIsNotLostToTheNetworkStillComingUp(t *testing.T) {
	manager, raised := managerOwingAReturn(t)

	manager.WatchNetwork()
	manager.watch.schedule(manager.onNetworkSettled)

	select {
	case origin := <-raised:
		if origin != originReturn {
			t.Errorf("raised as %v, want the return", origin)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session was not returned after the network settled")
	}
}

func TestARefusedAdapterOwesTheReturnAgain(t *testing.T) {
	manager, raised := managerOwingAReturn(t)
	manager.startNetworkWatch()
	tunnel := newStandingBackend(StateDisconnected)
	manager.active = tunnel
	manager.origin = originReturn

	manager.noteFailure(tunnel, ErrAdapterFailed)

	manager.watch.mutex.Lock()
	armed := manager.watch.later != nil
	manager.watch.mutex.Unlock()
	if !armed {
		t.Fatal("nothing is going to ask again")
	}
	manager.onNetworkSettled()
	select {
	case origin := <-raised:
		if origin != originReturn {
			t.Errorf("raised as %v, want the return", origin)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the next decision did not return the session")
	}
}

func TestAReturnThatFailedLateIsAskedAgainUnlessStopped(t *testing.T) {
	for _, test := range []struct {
		failure error
		stopped bool
	}{
		{ErrHandshakeTimeout, false}, {ErrHandshakeTimeout, true},
		{ErrServerUnresolved, false}, {ErrServerUnresolved, true},
	} {
		manager, raised := managerOwingAReturn(t)
		manager.startNetworkWatch()
		tunnel := newStandingBackend(StateDisconnected)
		manager.active = tunnel
		manager.origin = originReturn

		manager.noteFailure(tunnel, test.failure)

		manager.watch.mutex.Lock()
		armed := manager.watch.later != nil
		manager.watch.mutex.Unlock()
		if !armed {
			t.Fatal("nothing is going to ask again")
		}
		if test.stopped {
			manager.Stop(false)
		}
		manager.onNetworkSettled()
		if test.stopped {
			expectNothingRaised(t, raised)
			continue
		}
		select {
		case origin := <-raised:
			if origin != originReturn {
				t.Errorf("raised as %v, want the return", origin)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the next decision did not return the session")
		}
	}
}

func TestOnlyAnAdapterRefusedWithNobodyWatchingIsAskedAgain(t *testing.T) {
	for _, refusal := range []struct {
		origin startOrigin
		err    error
	}{
		{originAsked, ErrAdapterFailed},
		{originReturn, ErrStartFailed},
	} {
		manager, _ := managerOwingAReturn(t)
		manager.startNetworkWatch()
		tunnel := newStandingBackend(StateDisconnected)
		manager.active = tunnel
		manager.origin = refusal.origin

		manager.noteFailure(tunnel, refusal.err)

		manager.watch.mutex.Lock()
		armed := manager.watch.later != nil
		manager.watch.mutex.Unlock()
		if _, owed := manager.takeReturnOwed(); armed || owed {
			t.Errorf("%v refused with %v was asked again", refusal.origin, refusal.err)
		}
	}
}

// managerAfterAFailedRestart holds a session whose restart failed, with
// unattended starts handed to the channel.
func managerAfterAFailedRestart(t *testing.T, network netid.Fingerprint) (*Manager, chan startOrigin) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	manager.startNetworkWatch()
	standIn(manager, network)
	tunnel := newStandingBackend(StateDisconnected)
	manager.active = tunnel
	manager.config = []byte(sampleConfig)
	manager.origin = originRestart
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}

	manager.noteFailure(tunnel, ErrHandshakeTimeout)
	return manager, raised
}

func TestAFailedRestartIsAskedAgain(t *testing.T) {
	manager, raised := managerAfterAFailedRestart(t, otherNetwork)

	manager.watch.mutex.Lock()
	armed := manager.watch.later != nil
	manager.watch.mutex.Unlock()
	if !armed {
		t.Fatal("nothing is going to ask again")
	}
	manager.onNetworkSettled()
	select {
	case origin := <-raised:
		if origin != originRestart {
			t.Errorf("raised as %v, want a restart", origin)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the next decision did not raise the tunnel again")
	}
}

func TestAFailedRestartIsNotAskedAgainAfterAStop(t *testing.T) {
	manager, raised := managerAfterAFailedRestart(t, otherNetwork)

	manager.Stop(false)
	manager.onNetworkSettled()

	select {
	case origin := <-raised:
		t.Errorf("raised as %v after a stop", origin)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestAFailedRestartIsNotAskedAgainInATrustedNetwork(t *testing.T) {
	manager, raised := managerAfterAFailedRestart(t, trustedNetwork)
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})

	manager.onNetworkSettled()

	select {
	case origin := <-raised:
		t.Errorf("raised as %v in a trusted network", origin)
	case <-time.After(200 * time.Millisecond):
	}
}

var quickRetry = jsonstore.Pace{First: time.Millisecond, Last: time.Millisecond}

// blockPath stands a directory with something inside where [path] is, which no
// read, rename or remove gets past, and answers how to put back what was there.
func blockPath(t *testing.T, path string) (unblock func()) {
	t.Helper()
	aside := path + ".aside"
	_, err := os.Stat(path)
	held := err == nil
	if held {
		if err := os.Rename(path, aside); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o755); err != nil {
		t.Fatalf("could not stand a directory in the way: %v", err)
	}
	return func() {
		t.Helper()
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if !held {
			return
		}
		// A link, unlike a rename, leaves alone what a retry wrote meanwhile.
		if err := os.Link(aside, path); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
}

func TestRulesThatWouldNotBeWrittenDownAreWrittenOnceTheyCan(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	manager.rulesWrites.Pace = quickRetry
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
	path := networkRulesPath(data)
	unblock := blockPath(t, path)

	stateRules(manager, netrules.Rules{})
	unblock()

	waitFor(t, "the emptied rules written down", func() bool {
		rules, err := manager.rulesStore.Read()
		return err == nil && rules.Empty()
	})
	if rules := managerOver(t, data, &recordingFilters{}).NetworkRules(); !rules.Empty() {
		t.Errorf("the next run restored %v, want the rules emptied", rules.Trusted)
	}
}

// unreadRules is the service starting again over rules that would not read,
// answering the read owed for later, with the rules put back.
func unreadRules(t *testing.T, stored netrules.Rules) (*Manager, func() bool) {
	t.Helper()
	manager, data := managerWithOwnStores(t)
	stateRules(manager, stored)
	next := managerOver(t, data, &recordingFilters{})
	standIn(next, trustedNetwork)
	var reread func() bool
	next.reread = func(read func() bool) { reread = read }
	unblock := blockPath(t, networkRulesPath(data))
	next.RestoreNetworkRules()
	if reread == nil {
		t.Fatal("nothing is going to read the rules again")
	}
	unblock()
	return next, reread
}

func TestRulesThatWouldNotReadDecideNothingUntilTheyRead(t *testing.T) {
	next, reread := unreadRules(t, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
	next.mutex.Lock()
	next.returnOwed = owedStart{owed: true}
	next.mutex.Unlock()

	if action := next.rules.Decide(netid.Network{Fingerprint: trustedNetwork}, netrules.TunnelUp); action != netrules.Nothing {
		t.Errorf("rules that would not read decided %q", action)
	}
	if _, owed := next.takeReturnOwed(); owed {
		t.Error("the return was spent before the rules that may forbid it were read")
	}

	if !reread() {
		t.Fatal("rules that read were asked for again")
	}
	if rules := next.NetworkRules(); len(rules.Trusted) != 1 || rules.Trusted[0].Fingerprint != trustedNetwork {
		t.Errorf("the rules read late are %v", rules.Trusted)
	}
}

func TestRulesTheClientStatesWinOverOnesReadLate(t *testing.T) {
	next, reread := unreadRules(t, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: otherNetwork}}})

	stateRules(next, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
	reread()

	if rules := next.NetworkRules(); len(rules.Trusted) != 1 || rules.Trusted[0].Fingerprint != trustedNetwork {
		t.Errorf("the rules are %v, want the client's", rules.Trusted)
	}
}

// A read owed for rules that would not read ends in a network pass, which tells
// listeners the service gives only after the manager is built.
func TestBuildingTheManagerLeavesTheStoredRulesToTheService(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})

	next, err := newManager("verqis-service.exe", data,
		func(*splittunnel.Manager) killswitch.Filters { return &recordingFilters{} })
	if err != nil {
		t.Fatalf("could not build a manager: %v", err)
	}
	t.Cleanup(next.stopNetworkWatch)
	if rules := next.NetworkRules(); !rules.Empty() {
		t.Errorf("building the manager read the rules %v", rules.Trusted)
	}

	next.RestoreNetworkRules()
	if rules := next.NetworkRules(); len(rules.Trusted) != 1 || rules.Trusted[0].Fingerprint != trustedNetwork {
		t.Errorf("the restored rules are %v", rules.Trusted)
	}
}

func TestAStopThatCouldNotForgetTheTunnelForgetsItOnceItCan(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	// Slower than quickRetry, so no retry lands while unblock has the path empty.
	manager.lastSession.writes.Pace = jsonstore.Pace{First: 50 * time.Millisecond, Last: 50 * time.Millisecond}
	manager.config = []byte(sampleConfig)
	manager.returnWanted = true
	manager.rememberSession()
	remembered := lastSessionPath(data)
	unblock := blockPath(t, remembered)

	manager.Stop(false)
	if raw := manager.sessionToReturn(manager.stopCount()); raw != nil {
		t.Errorf("a session stopped by hand would come back in this run: %q", raw)
	}
	unblock()

	waitFor(t, "the remembered tunnel forgotten", func() bool {
		_, err := os.Stat(remembered)
		return os.IsNotExist(err)
	})
	if raw := managerOver(t, data, &recordingFilters{}).sessionToReturn(0); raw != nil {
		t.Errorf("a session stopped by hand came back after a restart: %q", raw)
	}
}

// managerOwingAnUnreadReturn owes a return of a session that [unread] kept from
// reading on the first pass, and answers how to put it back.
func managerOwingAnUnreadReturn(t *testing.T, unread func(*testing.T, *Manager) func()) (*Manager, chan startOrigin, func()) {
	t.Helper()
	manager, raised := managerOwingAReturn(t)
	manager.storeRetry = jsonstore.Pace{First: time.Hour}
	unblock := unread(t, manager)
	manager.startNetworkWatch()
	manager.mutex.Lock()
	manager.returnOwed = owedStart{owed: true}
	manager.mutex.Unlock()

	manager.onNetworkSettled()
	select {
	case origin := <-raised:
		t.Fatalf("raised as %v out of a session that would not read", origin)
	default:
	}
	manager.watch.mutex.Lock()
	armed := manager.watch.later != nil
	manager.watch.mutex.Unlock()
	if !armed {
		t.Fatal("nothing is going to read the session again")
	}
	return manager, raised, unblock
}

func blockedSession(t *testing.T, manager *Manager) func() {
	return blockPath(t, manager.lastSession.path)
}

// refusedUnseal stands for DPAPI refusing for a moment a file it reads after.
func refusedUnseal(_ *testing.T, manager *Manager) func() {
	var refusing atomic.Bool
	refusing.Store(true)
	manager.lastSession.unseal = func(sealed []byte) ([]byte, error) {
		if refusing.Load() {
			return nil, errors.New("the key service is not up yet")
		}
		return unseal(sealed)
	}
	return func() { refusing.Store(false) }
}

func TestASessionThatWouldNotReadIsReturnedOnceItReads(t *testing.T) {
	for name, unread := range map[string]func(*testing.T, *Manager) func(){
		"the file":   blockedSession,
		"the unseal": refusedUnseal,
	} {
		t.Run(name, func(t *testing.T) {
			manager, raised, unblock := managerOwingAnUnreadReturn(t, unread)
			unblock()

			manager.onNetworkSettled()

			select {
			case origin := <-raised:
				if origin != originReturn {
					t.Errorf("raised as %v, want the return", origin)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the session was not returned once it read")
			}
		})
	}
}

func TestASessionReadLateIsNotReturnedAfterAStop(t *testing.T) {
	manager, raised, unblock := managerOwingAnUnreadReturn(t, blockedSession)
	manager.lastSession.writes.Pace = jsonstore.Pace{First: time.Hour}

	manager.Stop(false)
	unblock()
	manager.onNetworkSettled()

	select {
	case origin := <-raised:
		t.Errorf("raised as %v after a stop", origin)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestAForgottenClientLeavesTheServiceNothingToRaise(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	manager.config = []byte(sampleConfig)
	manager.returnWanted = true
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}, Connect: true})
	manager.SetInvisibility(true)

	if err := manager.Forget(); err != nil {
		t.Fatalf("forgetting failed: %v", err)
	}

	next := managerOver(t, data, &recordingFilters{})
	next.RestoreInvisibility()
	if rules := next.NetworkRules(); !rules.Empty() || rules.Connect {
		t.Errorf("the next run restored the rules %v", rules)
	}
	if raw := next.lastSession.Load(); raw != nil {
		t.Errorf("the next run remembers the tunnel %q", raw)
	}
	if next.invisibility.Wanted() {
		t.Error("the next run restored the invisibility wish")
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("the kill switch is %q after forgetting", mode)
	}
}

func TestAForgetThatCouldNotClearADocumentSaysSoAndStillOwesIt(t *testing.T) {
	for name, pathOf := range map[string]func(*Manager, string) string{
		UnsavedNetworkRules: func(_ *Manager, data string) string { return networkRulesPath(data) },
		UnsavedInvisibility: func(_ *Manager, data string) string { return invisibilityPath(data) },
		UnsavedSession:      func(manager *Manager, _ string) string { return manager.lastSession.path },
	} {
		t.Run(name, func(t *testing.T) {
			manager, data := managerWithOwnStores(t)
			manager.config = []byte(sampleConfig)
			manager.returnWanted = true
			stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}, Connect: true})
			manager.SetInvisibility(true)
			later := jsonstore.Pace{First: time.Hour}
			manager.rulesWrites.Pace = later
			manager.invisibilityWrites.Pace = later
			manager.lastSession.writes.Pace = later
			blockPath(t, pathOf(manager, data))

			if err := manager.Forget(); !errors.Is(err, ErrForgetUnsaved) {
				t.Errorf("a forget that left a document behind answered %v", err)
			}
			if owed := manager.unforgotten(); !slices.Equal(owed, []string{name}) {
				t.Errorf("owed %v, want only %s", owed, name)
			}
		})
	}
}

func TestAWriteThatKeepsFailingIsReportedAndClearedOnceItGoesDown(t *testing.T) {
	manager, data := managerWithOwnStores(t)
	manager.rulesWrites.Pace = quickRetry
	states := make(chan Snapshot, 16)
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		states <- snapshot
	}
	unblock := blockPath(t, networkRulesPath(data))

	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})

	awaitUnsaved := func(want bool) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case snapshot := <-states:
				if slices.Contains(snapshot.Unsaved, UnsavedNetworkRules) == want {
					return
				}
			case <-deadline:
				t.Fatalf("no state said the rules are unsaved: %v", want)
			}
		}
	}
	awaitUnsaved(true)
	unblock()
	awaitUnsaved(false)
}

// failingFirst hands unattended starts to the channel, refusing the first
// with [refusal] as an engine that could not resolve its server does.
func failingFirst(manager *Manager, refusal error) chan startOrigin {
	raised := make(chan startOrigin, 4)
	var mutex sync.Mutex
	refused := false
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		mutex.Lock()
		first := !refused
		refused = true
		mutex.Unlock()
		raised <- origin
		if first {
			return refusal
		}
		return nil
	}
	return raised
}

func expectRaised(t *testing.T, raised chan startOrigin, want startOrigin) {
	t.Helper()
	select {
	case origin := <-raised:
		if origin != want {
			t.Errorf("raised as %v, want %v", origin, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was raised")
	}
}

func expectAskedAgain(t *testing.T, manager *Manager) {
	t.Helper()
	if !askedAgain(manager) {
		t.Fatal("nothing is going to ask again")
	}
}

func askedAgain(manager *Manager) bool {
	manager.watch.mutex.Lock()
	defer manager.watch.mutex.Unlock()
	return manager.watch.later != nil
}

// managerRestarting has a session up over [otherNetwork] and a restart of it
// decided, with unattended starts refused first with [refusal].
func managerRestarting(t *testing.T, refusal error) (*Manager, restartDecided, chan startOrigin) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	manager.startNetworkWatch()
	standIn(manager, otherNetwork)
	manager.settleNetwork()
	raisedOn(t, manager, &standing{})
	raised := failingFirst(manager, refusal)
	restart, taken := manager.decideRestart(owedStart{}, nil, nil, "a test", false)
	if !taken {
		t.Fatal("the restart was refused")
	}
	return manager, restart, raised
}

// overPacing has the wait the last restart left run out.
func overPacing(manager *Manager) {
	manager.mutex.Lock()
	manager.pacing.at = time.Now().Add(-time.Hour)
	manager.mutex.Unlock()
}

func TestARestartRefusedBeforeTheEngineAnsweredIsAskedAgain(t *testing.T) {
	manager, restart, raised := managerRestarting(t, ErrStartFailed)

	manager.raiseDecided(restart)
	manager.restartEnded()
	expectRaised(t, raised, originRestart)
	expectAskedAgain(t, manager)

	overPacing(manager)
	manager.onNetworkSettled()
	expectRaised(t, raised, originRestart)
}

func TestAFailedRestartIsAskedAgainOnceItsWaitIsOver(t *testing.T) {
	for _, test := range []struct {
		name   string
		spent  int
		during func(*Manager)
		want   time.Duration
	}{
		{"nothing moves", 0, func(*Manager) {}, restartCooldown},
		{"a lease is renewed", 1, (*Manager).onNetworkSettled, 2 * restartCooldown},
		{"the network changes", 2, func(manager *Manager) {
			standIn(manager, trustedNetwork)
			manager.onNetworkSettled()
		}, restartCooldown},
		{"a stop by hand", 0, func(manager *Manager) { manager.Stop(false) }, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				manager, _ := managerWithOwnStores(t)
				manager.watch = &networkWatch{}
				manager.readCaptures = func(func(route.Interface) bool) ([]route.Capture, error) { return nil, nil }
				standIn(manager, otherNetwork)
				manager.settleNetwork()
				raisedOn(t, manager, &standing{})
				raised := failingFirst(manager, ErrStartFailed)
				manager.pacing = restartPacing{at: time.Now().Add(-restartMemory), spent: test.spent}
				restart, taken := manager.decideRestart(owedStart{}, nil, nil, "a test", true)
				if !taken {
					t.Fatal("the restart was refused")
				}

				manager.raiseDecided(restart)
				expectRaised(t, raised, originRestart)
				time.Sleep(time.Second)
				manager.restartEnded()
				ended := time.Now()
				time.Sleep(restartCooldown / 3)
				test.during(manager)

				select {
				case <-raised:
					if waited := time.Since(ended); test.want == 0 || waited != test.want {
						t.Errorf("raised again after %v, want %v", waited, test.want)
					}
				case <-time.After(restartMemory):
					if test.want != 0 {
						t.Error("the restart was not asked again")
					}
				}
			})
		})
	}
}

func TestARestartRefusedForItsConfigOrOvertakenIsNotAskedAgain(t *testing.T) {
	manager, restart, raised := managerRestarting(t, ErrInvalidConfig)
	manager.raiseDecided(restart)
	expectRaised(t, raised, originRestart)
	if _, owed := manager.take(&manager.restartOwed); owed {
		t.Error("a config nothing raises was asked again")
	}

	manager, restart, raised = managerRestarting(t, ErrStartFailed)
	manager.raiseDecided(restart)
	manager.restartEnded()
	expectRaised(t, raised, originRestart)
	manager.Stop(false)
	overPacing(manager)
	manager.onNetworkSettled()
	expectNothingRaised(t, raised)
}

func TestAnOwedRestartTakenBeforeAStopRaisesNothing(t *testing.T) {
	manager, restart, raised := managerRestarting(t, ErrStartFailed)
	manager.raiseDecided(restart)
	manager.restartEnded()
	expectRaised(t, raised, originRestart)
	token, owed := manager.take(&manager.restartOwed)
	if !owed {
		t.Fatal("the failed restart was not owed")
	}

	manager.Stop(false)
	overPacing(manager)
	manager.restartAgain(false, token)
	expectNothingRaised(t, raised)
}

// managerSlowToStop has a session up whose engine stays coming down until the
// test lets it, and a restart of it decided.
func managerSlowToStop(t *testing.T) (*Manager, *slowToStop, restartDecided, chan startOrigin) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	session := &slowToStop{}
	raisedOn(t, manager, &session.standing)
	manager.mutex.Lock()
	manager.active = session
	manager.mutex.Unlock()
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	restart, taken := manager.decideRestart(owedStart{}, nil, nil, "a test", false)
	if !taken {
		t.Fatal("the restart was refused")
	}
	return manager, session, restart, raised
}

func TestARestartWaitsForAnEngineSlowToStopAndRaisesItOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session, restart, raised := managerSlowToStop(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			manager.raiseDecided(restart)
		}()

		select {
		case origin := <-raised:
			t.Fatalf("raised as %v while the engine was still coming down", origin)
		case <-time.After(restartShutdown + time.Second):
		}
		session.set(StateDisconnected)
		manager.releaseWaiters()
		within.Receive(t, done, "the restart being raised")
		expectRaised(t, raised, originRestart)
		expectNothingRaised(t, raised)
	})
}

func TestAStopWhileARestartWaitsForTheEngineRaisesNothing(t *testing.T) {
	manager, session, restart, raised := managerSlowToStop(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.raiseDecided(restart)
	}()

	manager.Stop(false)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the restart outlived the stop")
	}
	session.set(StateDisconnected)
	manager.releaseWaiters()
	expectNothingRaised(t, raised)
}

func TestAReturnRefusedBeforeTheEngineAnsweredIsAskedAgain(t *testing.T) {
	manager, _ := managerOwingAReturn(t)
	manager.startNetworkWatch()
	raised := failingFirst(manager, ErrStartFailed)
	manager.returnOwed = owedStart{owed: true, token: manager.stopCount()}

	manager.onNetworkSettled()
	expectRaised(t, raised, originReturn)
	// The refused return is owed before the pass that asks again is armed.
	waitFor(t, "the return owed and asked again", func() bool {
		manager.mutex.Lock()
		owed := manager.returnOwed.owed
		manager.mutex.Unlock()
		return owed && askedAgain(manager)
	})

	manager.onNetworkSettled()
	expectRaised(t, raised, originReturn)
}

func TestAReturnOwedBeforeAStopIsNotMadeAfterIt(t *testing.T) {
	manager, raised := managerOwingAReturn(t)
	manager.returnOwed = owedStart{owed: true, token: manager.stopCount()}

	manager.Stop(false)
	// The session is still on disk, as before the clear of the stop lands.
	manager.config = []byte(sampleConfig)
	manager.returnWanted = true
	manager.rememberSession()
	manager.config, manager.returnWanted = nil, false
	manager.onNetworkSettled()

	expectNothingRaised(t, raised)
}

// managerRaisingByRule trusts [trustedNetwork] and connects elsewhere, standing
// in [otherNetwork] over a session that is down.
func managerRaisingByRule(t *testing.T) *Manager {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	manager.startNetworkWatch()
	standIn(manager, otherNetwork)
	manager.config = []byte(sampleConfig)
	manager.rules.SetRules(netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}, Connect: true})
	return manager
}

func awaitRuleRaise(t *testing.T, manager *Manager) {
	t.Helper()
	waitFor(t, "the raise by the rule over", func() bool {
		manager.mutex.Lock()
		defer manager.mutex.Unlock()
		return !manager.raisingByRule
	})
}

func TestTakingConnectBackCallsOffOnlyTheRaiseConnectDecided(t *testing.T) {
	for _, test := range []struct {
		name     string
		lowered  bool
		goesAway bool
	}{
		{"connect alone", false, true},
		{"a return of what a rule lowered", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := managerRaisingByRule(t)
			if test.lowered {
				manager.rules.SetRules(netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
				if action := manager.rules.Decide(netid.Network{Fingerprint: trustedNetwork}, netrules.TunnelUp); action != netrules.Lower {
					t.Fatalf("the trusted network did %q", action)
				}
			}
			release, claimed := make(chan struct{}), make(chan error, 1)
			manager.startUnattended = func(raw []byte, origin startOrigin, token int) error {
				<-release
				claim, err := manager.beginStart(&standing{}, termsOf(raw), origin, token)
				if err == nil {
					manager.endStart(false, claim)
				}
				claimed <- err
				return nil
			}

			manager.onNetworkSettled()
			stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
			close(release)

			err := within.Receive(t, claimed, "the raise's claim")
			if test.goesAway && !errors.Is(err, errSuperseded) {
				t.Errorf("the raise Connect decided went on after Connect was taken back: %v", err)
			}
			if !test.goesAway && err != nil {
				t.Errorf("the return of what a rule lowered was refused: %v", err)
			}
			awaitRuleRaise(t, manager)
		})
	}
}

func TestARaiseByARuleRefusedBeforeTheEngineAnsweredIsAskedAgain(t *testing.T) {
	manager := managerRaisingByRule(t)
	raised := failingFirst(manager, ErrStartFailed)

	manager.onNetworkSettled()
	expectRaised(t, raised, originRule)
	awaitRuleRaise(t, manager)
	expectAskedAgain(t, manager)

	manager.onNetworkSettled()
	expectRaised(t, raised, originRule)
}

func TestAStartOnItsWayIntoATrustedNetworkIsTakenDownAndRaisedOnceOutside(t *testing.T) {
	manager := managerRaisingByRule(t)
	entered, release := make(chan struct{}, 2), make(chan struct{})
	superseded := make(chan bool, 2)
	manager.startUnattended = func(_ []byte, _ startOrigin, token int) error {
		entered <- struct{}{}
		<-release
		superseded <- manager.intentContext(token).Err() != nil
		return nil
	}

	manager.onNetworkSettled()
	within.Receive(t, entered, "the first raise starting")
	// The engine is still resolving its server as the machine enters the trusted network.
	standIn(manager, trustedNetwork)
	manager.onNetworkSettled()
	close(release)
	if !within.Receive(t, superseded, "the first raise ending") {
		t.Fatal("the start went on into the trusted network")
	}
	awaitRuleRaise(t, manager)

	standIn(manager, otherNetwork)
	manager.onNetworkSettled()
	within.Receive(t, entered, "the raise outside the trusted network starting")
	if within.Receive(t, superseded, "the raise outside the trusted network ending") {
		t.Error("the raise outside the trusted network was superseded")
	}
	awaitRuleRaise(t, manager)
	manager.mutex.Lock()
	manager.active = &standing{state: StateConnected}
	manager.mutex.Unlock()
	manager.onNetworkSettled()
	select {
	case <-entered:
		t.Error("the tunnel was raised twice")
	case <-time.After(100 * time.Millisecond):
	}
}

// heldStop is a session whose stop waits for [release], as a pass that has
// decided and is overtaken before it acts.
type heldStop struct {
	standing
	entered, release chan struct{}
}

func (s *heldStop) Stop() {
	close(s.entered)
	<-s.release
	s.standing.Stop()
}

func TestTrustTakenAwayWhileATrustedNetworkLowersTheTunnelGivesItBack(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, trustedNetwork)
	manager.config = []byte(sampleConfig)
	session := &heldStop{standing: standing{state: StateConnected}, entered: make(chan struct{}), release: make(chan struct{})}
	manager.active = session
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	manager.rules.SetRules(netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})

	lowered := make(chan struct{})
	go func() {
		defer close(lowered)
		manager.networkSettled()
	}()
	within.Receive(t, session.entered, "the pass reaching the session's stop")
	cleared := make(chan struct{})
	go func() {
		defer close(cleared)
		manager.SetNetworkRules(netrules.Rules{})
	}()
	// The client's rules reach the service while the pass is under way.
	waitFor(t, "the rules to be taken in hand", func() bool {
		if manager.rulesChange.TryLock() {
			manager.rulesChange.Unlock()
			return false
		}
		return true
	})
	close(session.release)
	within.Receive(t, lowered, "the pass lowering the tunnel")
	within.Receive(t, cleared, "the rules being cleared")

	expectRaised(t, raised, originRule)
}

// interrupted answers a pass that has already found the session up, [then] running before it decides.
type interrupted struct {
	standing
	then func()
}

func (s *interrupted) roams() bool {
	if then := s.then; then != nil {
		s.then = nil
		then()
	}
	return false
}

func TestAPassThatFoundTheSessionUpBeforeItWasTakenDownRaisesNothing(t *testing.T) {
	for name, takeDown := range map[string]func(*Manager){
		"a stop":  func(manager *Manager) { manager.Stop(false) },
		"a pause": func(manager *Manager) { _ = manager.Pause(time.Now().Add(time.Hour), false) },
	} {
		t.Run(name, func(t *testing.T) {
			manager, _ := managerWithOwnStores(t)
			t.Cleanup(manager.CancelPause)
			standIn(manager, otherNetwork)
			manager.settleNetwork()
			session := &interrupted{standing: standing{state: StateConnected}}
			manager.active, manager.config = session, []byte(sampleConfig)
			raised := failingFirst(manager, nil)
			manager.resumed = true
			session.then = func() { takeDown(manager) }

			manager.onNetworkSettled()

			expectNothingRaised(t, raised)
		})
	}
}

func TestASilenceHeardAfterAStopRaisesNothing(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	session := &standing{state: StateReconnecting}
	manager.active, manager.config = session, []byte(sampleConfig)
	raised := failingFirst(manager, nil)

	manager.Stop(false)
	manager.noteTunnelState(session, StateReconnecting)

	expectNothingRaised(t, raised)
}

func TestARestartGoesByTheSessionStandingNotByTheLastStop(t *testing.T) {
	for name, test := range map[string]struct {
		begin func(*testing.T, *Manager)
		taken bool
	}{
		"stopped": {func(*testing.T, *Manager) {}, false},
		"started again": {func(t *testing.T, manager *Manager) {
			raisedOn(t, manager, &standing{})
		}, true},
		"held for a network": {func(t *testing.T, manager *Manager) {
			standIn(manager, netid.Fingerprint{})
			if err := manager.Start([]byte(waitingConfig)); err != nil {
				t.Fatalf("the start was refused: %v", err)
			}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			manager, _ := managerWithOwnStores(t)
			raisedOn(t, manager, &standing{})
			manager.Stop(false)
			test.begin(t, manager)

			from := workedOut{config: manager.config}
			restart, taken := manager.decideRestart(owedStart{}, &from, []byte(sampleConfig), "a test", false)

			if taken != test.taken || !taken && restart.wait == 0 {
				t.Errorf("taken %v, asked again in %v", taken, restart.wait)
			}
		})
	}
}

func oweReturn(t *testing.T, manager *Manager) {
	t.Helper()
	if err := manager.lastSession.Save([]byte(sampleConfig)); err != nil {
		t.Fatal(err)
	}
	manager.returnOwed = owedStart{owed: true, token: manager.stopCount()}
}

func TestEmptyRulesReadLateLeaveTheSessionToReturnUnlessStopped(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		next, reread := unreadRules(t, netrules.Rules{})
		oweReturn(t, next)
		raised := failingFirst(next, nil)

		if stopped {
			next.Stop(false)
		}
		reread()

		if !stopped {
			expectRaised(t, raised, originReturn)
			continue
		}
		expectNothingRaised(t, raised)
		if raw := next.lastSession.Load(); raw != nil {
			t.Errorf("a session stopped by hand is still remembered: %q", raw)
		}
	}
}

func TestEmptyRulesOfTheClientLeaveTheSessionToReturn(t *testing.T) {
	manager, raised := managerOwingAReturn(t)
	oweReturn(t, manager)
	remembered := func() bool { return manager.lastSession.Load() != nil }

	stateRules(manager, netrules.Rules{})
	if !remembered() {
		t.Fatal("the session owed was forgotten")
	}
	raise := manager.startUnattended
	manager.startUnattended = func(raw []byte, origin startOrigin, token int) error {
		stateRules(manager, netrules.Rules{})
		return raise(raw, origin, token)
	}
	manager.onNetworkSettled()
	expectRaised(t, raised, originReturn)
	if !remembered() {
		t.Error("the session on its way back was forgotten")
	}
}

func TestAStartThatAsksForNoReturnReplacesTheOneOwed(t *testing.T) {
	manager, _ := managerOwingAReturn(t)
	oweReturn(t, manager)
	manager.chooseBackend = func(string, ProxySession) (backend, error) { return &standing{}, nil }

	if err := manager.Start([]byte(`{"protocol":"awg","reconnectOnNetworkChange":false}`)); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}

	if raw := manager.lastSession.Load(); raw != nil {
		t.Errorf("a session that asked for no return is remembered: %q", raw)
	}
}

// managerPastItsRetries has a start of [origin] fail unanswered once the time given to its retries is over.
func managerPastItsRetries(t *testing.T, origin startOrigin) (*Manager, *standing, chan startOrigin) {
	t.Helper()
	manager, raised := managerOwingAReturn(t)
	manager.startNetworkWatch()
	manager.settleNetwork()
	session := &standing{state: StateDisconnected}
	manager.active, manager.config, manager.origin = session, []byte(sampleConfig), origin
	manager.unansweredRetry.since = time.Now().Add(-adapterRetryWindow)

	manager.noteFailure(session, ErrHandshakeTimeout)

	if askedAgain(manager) {
		t.Fatal("asked again past the time given to the retries")
	}
	return manager, session, raised
}

func TestAStartPastItsRetriesWaitsForAnotherNetwork(t *testing.T) {
	for _, origin := range []startOrigin{originReturn, originResume} {
		manager, session, raised := managerPastItsRetries(t, origin)
		if snapshot := manager.Snapshot(); snapshot.RetryLeft != 0 || snapshot.RetryWait != 0 {
			t.Errorf("counting down %v of %v with nothing due", snapshot.RetryLeft, snapshot.RetryWait)
		}

		manager.onNetworkSettled()
		standIn(manager, netid.Fingerprint{})
		manager.onNetworkSettled()
		expectNothingRaised(t, raised)

		standIn(manager, trustedNetwork)
		manager.onNetworkSettled()
		expectRaised(t, raised, origin)

		manager.noteFailure(session, ErrHandshakeTimeout)
		expectAskedAgain(t, manager)
	}
}

func TestAStartWaitingForAnotherNetworkIsCalledOff(t *testing.T) {
	for name, callOff := range map[string]func(*testing.T, *Manager, *standing){
		"by a stop":  func(_ *testing.T, manager *Manager, _ *standing) { manager.Stop(false) },
		"by a reset": func(_ *testing.T, manager *Manager, _ *standing) { _ = manager.Forget() },
		"by a pause": func(t *testing.T, manager *Manager, _ *standing) {
			if err := manager.Pause(time.Now().Add(time.Hour), false); err != nil {
				t.Fatalf("the pause was refused: %v", err)
			}
			manager.CancelPause()
		},
		"by a start by hand": func(t *testing.T, manager *Manager, session *standing) {
			raisedOn(t, manager, session)
			session.set(StateDisconnected)
		},
	} {
		for _, origin := range []startOrigin{originReturn, originResume} {
			t.Run(name, func(t *testing.T) {
				manager, session, raised := managerPastItsRetries(t, origin)

				var moved atomic.Bool
				manager.readNetwork = func(uint64) netid.Network {
					if moved.Load() {
						return netid.Network{Fingerprint: trustedNetwork}
					}
					return netid.Network{Fingerprint: otherNetwork}
				}

				callOff(t, manager, session)
				moved.Store(true)
				manager.onNetworkSettled()

				expectNothingRaised(t, raised)
			})
		}
	}
}

func TestAnEndOfAPauseWaitingForAnotherNetworkIsNotRaisedOnATrustedOne(t *testing.T) {
	manager, _, raised := managerPastItsRetries(t, originResume)
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})

	standIn(manager, trustedNetwork)
	manager.onNetworkSettled()
	expectNothingRaised(t, raised)
}
