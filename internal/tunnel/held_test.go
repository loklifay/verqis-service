package tunnel

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
	"verqis-service/internal/within"
)

const waitingConfig = `{"protocol":"awg","hostName":"198.51.100.7","awg_config_data":{},"waitForNetwork":true}`

// managerHoldingAStart has no network under it and a start held for one.
// The start the release makes goes to the channel.
func managerHoldingAStart(t *testing.T) (*Manager, chan startOrigin) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	if err := manager.start([]byte(waitingConfig), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	return manager, raised
}

func expectNothingRaised(t *testing.T, raised chan startOrigin) {
	t.Helper()
	select {
	case origin := <-raised:
		t.Errorf("a tunnel was raised as %v", origin)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestAStartWithNoNetworkWaitsWithoutAnAdapter(t *testing.T) {
	manager, raised := managerHoldingAStart(t)

	if state := manager.Snapshot().State; state != StateWaiting {
		t.Errorf("the state is %v, want %v", state, StateWaiting)
	}
	if manager.activeBackend() != nil {
		t.Error("an engine was started with no network to raise it over")
	}
	expectNothingRaised(t, raised)
}

func TestAStartOnANetworkIsNotHeldToNameIt(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, otherNetwork)
	manager.readNetwork = func(uint64) netid.Network {
		t.Error("the start waited for the network to be named")
		return netid.Network{Fingerprint: otherNetwork}
	}

	if manager.holdForNetwork(termsOf([]byte(waitingConfig)), originAsked, manager.stopCount()) {
		t.Error("a start was held on a network")
	}
}

func TestAStartThatDoesNotAskToWaitIsNotHeld(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})

	if manager.holdForNetwork(termsOf([]byte(sampleConfig)), originAsked, 0) {
		t.Error("a config that did not ask to wait was held")
	}
}

func TestTheNetworkArrivingRaisesTheStartThatWaited(t *testing.T) {
	manager, raised := managerHoldingAStart(t)
	standIn(manager, otherNetwork)

	manager.onNetworkSettled()

	select {
	case origin := <-raised:
		if origin != originAsked {
			t.Errorf("raised as %v, want the start that was asked for", origin)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the start was not raised once the network arrived")
	}
	if manager.holding() {
		t.Error("the start is still held after it was raised")
	}
}

func TestAStartHeldWhileTheNetworkIsUnheardIsRaisedByTheLook(t *testing.T) {
	manager, raised := managerHoldingAStart(t)
	standIn(manager, otherNetwork)

	manager.networkUnheard()

	select {
	case <-raised:
	case <-time.After(5 * time.Second):
		t.Fatal("the start was not raised by a look at the network")
	}
}

func TestAStartReleasedOntoANetworkNotAnsweringYetWaitsForTheNextPass(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		manager, raised := managerHoldingAStart(t)
		var tries atomic.Int32
		manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
			if tries.Add(1) == 1 {
				return ErrServerUnresolved
			}
			raised <- origin
			return nil
		}
		standIn(manager, otherNetwork)
		manager.onNetworkSettled()
		waitFor(t, "the refused start held again", func() bool { return tries.Load() == 1 && manager.holding() })

		if stopped {
			manager.Stop(false)
		}
		manager.onNetworkSettled()

		if stopped {
			expectNothingRaised(t, raised)
			continue
		}
		select {
		case origin := <-raised:
			if origin != originAsked {
				t.Errorf("raised as %v, want the start that was asked for", origin)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the start refused for now was not raised by the next pass")
		}
	}
}

func TestAStopDropsTheStartThatWaited(t *testing.T) {
	manager, raised := managerHoldingAStart(t)

	manager.Stop(false)
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()

	if state := manager.Snapshot().State; state != StateDisconnected {
		t.Errorf("the state is %v after the stop", state)
	}
	expectNothingRaised(t, raised)
}

func TestATrustedNetworkArrivingDropsTheStartThatWaited(t *testing.T) {
	manager, raised := managerHoldingAStart(t)
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})
	standIn(manager, trustedNetwork)

	manager.onNetworkSettled()

	expectNothingRaised(t, raised)
	if manager.holding() {
		t.Error("the start outlived a rule taking the tunnel down")
	}
}

func TestAStartThatWaitsIsNoSessionToReturnOnTopOf(t *testing.T) {
	manager, _ := managerHoldingAStart(t)

	if raw := manager.sessionToReturn(manager.stopCount()); raw != nil {
		t.Errorf("a session would return on top of the start that waits: %q", raw)
	}
}

func TestAStartClearsTheStopBeforeIt(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	manager.startUnattended = func([]byte, startOrigin, int) error { return nil }
	manager.Stop(false)

	if err := manager.start([]byte(waitingConfig), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}

	manager.mutex.Lock()
	asked := manager.stopAsked
	manager.mutex.Unlock()
	if asked {
		t.Error("a held start still reads as the stop before it")
	}
}

func TestAStopAfterAnUnattendedStartWasDecidedWins(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	decided := manager.stopCount()
	manager.Stop(false)

	if err := manager.start([]byte(waitingConfig), originRule, decided); err != nil {
		t.Fatalf("the superseded start failed: %v", err)
	}

	if manager.holding() {
		t.Error("a start decided before the stop is waiting to come up")
	}
	manager.mutex.Lock()
	asked := manager.stopAsked
	manager.mutex.Unlock()
	if !asked {
		t.Error("a superseded start cleared the stop after it")
	}
}

func TestAHeldStartIsNoTunnelToWaitFor(t *testing.T) {
	manager, _ := managerHoldingAStart(t)

	started := time.Now()
	if !manager.WaitForDisconnected(5 * time.Second) {
		t.Fatal("the wait timed out with no engine running")
	}
	if waited := time.Since(started); waited > time.Second {
		t.Errorf("waited %v for a start that never raised an engine", waited)
	}
}

// A route the start laid could be one the leftover set is about to take back.
func TestAStartWaitsForWhatAnEarlierRunLeftToGo(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	clearing := make(chan struct{})
	manager.cleared = clearing

	started := make(chan error, 1)
	go func() {
		started <- manager.start([]byte(waitingConfig), originAsked, manager.stopCount())
	}()
	select {
	case <-started:
		t.Fatal("the start went ahead while the leftovers were still being taken back")
	case <-time.After(100 * time.Millisecond):
	}

	close(clearing)
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("the start was refused: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the start did not go ahead once the leftovers were gone")
	}
	if state := manager.Snapshot().State; state != StateWaiting {
		t.Errorf("the state is %v, want %v", state, StateWaiting)
	}
}

func TestAStartAStopSupersededLeavesTheStartHeldAfterTheStop(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	earlier := manager.stopCount()
	manager.Stop(false)
	if err := manager.start([]byte(waitingConfig), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}

	// The earlier start reads a network only now, after the stop.
	standIn(manager, otherNetwork)
	if manager.holdForNetwork(termsOf([]byte(waitingConfig)), originAsked, earlier) {
		t.Error("the superseded start was held")
	}

	if !manager.holding() {
		t.Error("the superseded start dropped the one held after the stop")
	}
}

func networkArrivingMidHold(t *testing.T, second chan struct{}) (*Manager, chan startOrigin) {
	t.Helper()
	manager, _ := managerWithOwnStores(t)
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	reading, release := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	manager.networkPresent = func(uint64) bool {
		close(reading)
		<-release
		return false
	}
	manager.readNetwork = func(uint64) netid.Network {
		if reads.Add(1) == 2 {
			<-second
		}
		return netid.Network{Fingerprint: otherNetwork}
	}
	started := make(chan error, 1)
	go func() {
		started <- manager.start([]byte(waitingConfig), originAsked, manager.stopCount())
	}()
	within.Receive(t, reading, "the start reading the network")
	manager.onNetworkSettled()
	close(release)
	if err := within.Receive(t, started, "the start returning"); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	return manager, raised
}

func TestAStartHeldAsTheNetworkArrivedIsRaisedWithoutAnotherChange(t *testing.T) {
	second := make(chan struct{})
	close(second)
	_, raised := networkArrivingMidHold(t, second)

	select {
	case origin := <-raised:
		if origin != originAsked {
			t.Errorf("raised as %v, want the start that was asked for", origin)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the start held as the network arrived still waits for it")
	}
	expectNothingRaised(t, raised)
}

func TestAStopDropsTheStartHeldAsTheNetworkArrived(t *testing.T) {
	second := make(chan struct{})
	manager, raised := networkArrivingMidHold(t, second)

	manager.Stop(false)
	close(second)

	expectNothingRaised(t, raised)
	if manager.holding() {
		t.Error("the start is still held after the stop")
	}
}

const askedConfig = `{"protocol":"awg","hostName":"203.0.113.9","awg_config_data":{}}`

// releasingAStart lets the held start out once a network comes and stops it at
// the door of its claim until [claim] is called, which answers the claim.
func releasingAStart(t *testing.T) (manager *Manager, claim func() error) {
	t.Helper()
	manager, _ = managerWithOwnStores(t)
	standIn(manager, netid.Fingerprint{})
	door, claimed := make(chan struct{}), make(chan error, 1)
	released := make(chan struct{})
	manager.startUnattended = func(raw []byte, origin startOrigin, token int) error {
		close(released)
		<-door
		_, err := manager.beginStart(newStandingBackend(StateDisconnected), termsOf(raw), origin, token)
		claimed <- err
		return nil
	}
	if err := manager.start([]byte(waitingConfig), originAsked, manager.stopCount()); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("the start was not released once the network arrived")
	}
	return manager, func() error {
		close(door)
		return <-claimed
	}
}

func claimAsked(manager *Manager) error {
	manager.mutex.Lock()
	token := manager.askedTokenLocked()
	manager.mutex.Unlock()
	_, err := manager.beginStart(newStandingBackend(StateDisconnected), termsOf([]byte(askedConfig)), originAsked, token)
	return err
}

func TestAStartAskedBeforeTheReleasedOneClaimedReplacesIt(t *testing.T) {
	manager, claimReleased := releasingAStart(t)

	if err := claimAsked(manager); err != nil {
		t.Fatalf("the start asked for was refused: %v", err)
	}
	if err := claimReleased(); !errors.Is(err, errSuperseded) {
		t.Errorf("the released start claimed with %v, want it superseded", err)
	}

	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.sessions != 1 || string(manager.config) != askedConfig {
		t.Errorf("%d sessions on %s, want one on the start asked for", manager.sessions, manager.config)
	}
}

func TestANetworkTrustedBeforeTheReleasedStartClaimedCallsItOff(t *testing.T) {
	manager, claimReleased := releasingAStart(t)

	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: otherNetwork}}})

	if err := claimReleased(); !errors.Is(err, errSuperseded) {
		t.Errorf("the released start claimed with %v, want it called off", err)
	}
}

func TestAStartAskedAfterTheReleasedOneClaimedFindsItRunning(t *testing.T) {
	manager, claimReleased := releasingAStart(t)

	if err := claimReleased(); err != nil {
		t.Fatalf("the released start was refused: %v", err)
	}
	if err := claimAsked(manager); !errors.Is(err, ErrAlreadyRunning) {
		t.Errorf("the start asked for claimed with %v, want the running one", err)
	}

	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.sessions != 1 || string(manager.config) != waitingConfig {
		t.Errorf("%d sessions on %s, want one on the released start", manager.sessions, manager.config)
	}
	if manager.supersededLocked(manager.originToken) {
		t.Error("the start asked for superseded the released one after its claim")
	}
}

func TestAReleasedStartWaitsUntilItsClaimAndConnectsUntilItsEngineSpeaks(t *testing.T) {
	manager, _ := managerHoldingAStart(t)
	released, claim := make(chan struct{}), make(chan struct{})
	claimed, finish := make(chan error, 1), make(chan struct{})
	manager.startUnattended = func(raw []byte, origin startOrigin, token int) error {
		close(released)
		<-claim
		_, err := manager.beginStart(newStandingBackend(StateDisconnected), termsOf(raw), origin, token)
		claimed <- err
		<-finish
		return nil
	}
	t.Cleanup(func() { close(finish) })
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()
	within.Receive(t, released, "the released start")

	if state := manager.Snapshot().State; state != StateWaiting {
		t.Errorf("the state is %v before the claim, want %v", state, StateWaiting)
	}
	close(claim)
	if err := within.Receive(t, claimed, "the released start's claim"); err != nil {
		t.Fatalf("the released start was refused: %v", err)
	}
	if state := manager.Snapshot().State; state != StateConnecting {
		t.Errorf("the state is %v with the engine still down, want %v", state, StateConnecting)
	}

	engine := manager.activeBackend()
	manager.noteTunnelState(engine, StateConnecting)
	manager.noteTunnelState(engine, StateDisconnected)
	if state := manager.Snapshot().State; state != StateDisconnected {
		t.Errorf("the state is %v once the engine came down, want %v", state, StateDisconnected)
	}
}

func TestAStopOfAReleasedStartIsToldAtOnce(t *testing.T) {
	for _, claimed := range []bool{false, true} {
		manager, claimReleased := releasingAStart(t)
		if claimed {
			if err := claimReleased(); err != nil {
				t.Fatalf("the released start was refused: %v", err)
			}
		}

		manager.Stop(false)

		if state := manager.Snapshot().State; state != StateDisconnected {
			t.Errorf("the state is %v after the stop, want %v (claimed %v)", state, StateDisconnected, claimed)
		}
		if !claimed {
			if err := claimReleased(); !errors.Is(err, errSuperseded) {
				t.Errorf("the released start claimed with %v, want it superseded", err)
			}
		}
	}
}

func TestAReleasedStartThatFailedForGoodIsNoLongerOnItsWay(t *testing.T) {
	manager, _ := managerHoldingAStart(t)
	told := make(chan State, 8)
	manager.OnChange = func() { told <- manager.Snapshot().State }
	manager.startUnattended = func([]byte, startOrigin, int) error { return ErrInvalidConfig }
	standIn(manager, otherNetwork)

	manager.onNetworkSettled()

	for deadline := time.After(5 * time.Second); ; {
		select {
		case state := <-told:
			if state == StateDisconnected {
				return
			}
		case <-deadline:
			t.Fatal("the refusal of the released start was not told")
		}
	}
}

func TestTheTryAfterAFailedReleaseIsTold(t *testing.T) {
	for _, lost := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			manager, _ := managerHoldingAStart(t)
			manager.watch = watchNetworkBy(func(func(), func()) (func(), error) { return func() {}, nil },
				networkTiming, manager.networkSettled, manager.networkUnheard, func(time.Duration) {})
			defer manager.stopNetworkWatch()
			if told := manager.Snapshot(); told.RetryLeft != 0 || told.RetryWait != 0 {
				t.Errorf("told %v of %v with no network yet", told.RetryLeft, told.RetryWait)
			}
			manager.startUnattended = func([]byte, startOrigin, int) error { return ErrServerUnresolved }
			standIn(manager, otherNetwork)
			manager.onNetworkSettled()
			synctest.Wait()
			time.Sleep(10 * time.Second)

			told := manager.Snapshot()
			if told.State != StateWaiting || told.RetryLeft != 20*time.Second || told.RetryWait != restartCooldown {
				t.Errorf("told %v and %v of %v", told.State, told.RetryLeft, told.RetryWait)
			}

			if lost {
				standIn(manager, netid.Fingerprint{})
				manager.onNetworkSettled()
			} else {
				manager.Stop(false)
			}

			if told = manager.Snapshot(); told.RetryLeft != 0 || told.RetryWait != 0 {
				t.Errorf("told %v of %v with the network lost: %v", told.RetryLeft, told.RetryWait, lost)
			}
		})
	}
}
