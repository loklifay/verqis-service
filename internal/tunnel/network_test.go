package tunnel

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
	"verqis-service/internal/route"
	"verqis-service/internal/within"
)

func TestAClockJumpRaisesATunnelThatCannotFollowItAlone(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)

	manager.clockJumped(time.Hour)
	manager.onNetworkSettled()

	select {
	case <-tunnel.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel was not taken down to be raised after the clock jumped")
	}
}

// What the service carries outside a session hears the move to another network,
// and a lease renewal on the same one says nothing.
func TestOnlyAMoveToAnotherNetworkIsHeard(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	manager.startUnattended = func([]byte, startOrigin, int) error { return nil }
	moves := 0
	manager.OnNetworkMoved = func() { moves++ }

	manager.onNetworkSettled()
	if moves != 0 {
		t.Fatalf("the same network was heard as a move %d times", moves)
	}
	standIn(manager, otherNetwork)
	manager.onNetworkSettled()
	if moves != 1 {
		t.Errorf("another network was heard %d times, want once", moves)
	}
}

func TestRulesSetDuringAMoveLeaveItToThePass(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	moves := 0
	manager.OnNetworkMoved = func() { moves++ }
	manager.silence.restarted()
	standIn(manager, otherNetwork)

	stateRules(manager, netrules.Rules{})
	manager.onNetworkSettled()
	manager.onNetworkSettled()

	if moves != 1 {
		t.Errorf("the move was heard %d times, want once", moves)
	}
	expectRaised(t, raised, originRestart)
	expectNothingRaised(t, raised)
	if manager.silence != (silenceAfterRestart{}) {
		t.Errorf("the silence before the move still counts: %+v", manager.silence)
	}
}

var warp = route.Capture{Name: "CloudflareWARP", Index: 23, IPv4: true, IPv6: true}

func TestATunnelComingBesideTheSessionIsSentWithoutTheSessionChanging(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	var found []route.Capture
	manager.readCaptures = func(func(route.Interface) bool) ([]route.Capture, error) { return found, nil }
	var sent [][]route.Capture
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		sent = append(sent, snapshot.ForeignTunnels)
	}
	manager.Snapshot()

	manager.onNetworkSettled()
	found = []route.Capture{warp}
	manager.onNetworkSettled()
	manager.onNetworkSettled()

	if len(sent) != 1 || len(sent[0]) != 1 || sent[0][0] != warp {
		t.Fatalf("the states sent carried %v, want one carrying %v", sent, warp)
	}
}

// The check reads the routes to see the change. The state sent is read once
// more, by the listener in the order it sends.
func TestAChangeBesideTheSessionReadsTheRoutesForTheCheckAndTheStateAlone(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	reads := 0
	manager.readCaptures = func(func(route.Interface) bool) ([]route.Capture, error) {
		reads++
		return []route.Capture{warp}, nil
	}
	var sent [][]route.Capture
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		sent = append(sent, snapshot.ForeignTunnels)
	}

	manager.checkForeignTunnels()

	if reads != 2 {
		t.Errorf("the routes were read %d times, want twice", reads)
	}
	if len(sent) != 1 || len(sent[0]) != 1 || sent[0][0] != warp {
		t.Fatalf("the states sent carried %v, want one carrying %v", sent, warp)
	}
}

func TestAStateSentReadsTheRoutesOnlyForTheListener(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	reads := 0
	manager.readCaptures = func(func(route.Interface) bool) ([]route.Capture, error) {
		reads++
		return []route.Capture{warp}, nil
	}
	var sent [][]route.Capture
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		sent = append(sent, snapshot.ForeignTunnels)
	}

	manager.emitState()

	if reads != 1 {
		t.Errorf("the routes were read %d times, want once", reads)
	}
	if len(sent) != 1 || len(sent[0]) != 1 || sent[0][0] != warp {
		t.Fatalf("the states sent carried %v, want one carrying %v", sent, warp)
	}
}

func TestATunnelGoingAwayIsSentWithNoSessionUp(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	tunnel.Stop()
	found := []route.Capture{warp}
	manager.readCaptures = func(func(route.Interface) bool) ([]route.Capture, error) { return found, nil }
	manager.Snapshot()
	var sent [][]route.Capture
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		sent = append(sent, snapshot.ForeignTunnels)
	}

	found = nil
	manager.onNetworkSettled()

	if len(sent) != 1 || len(sent[0]) != 0 {
		t.Fatalf("the states sent carried %v, want one carrying none", sent)
	}
}

// queuedBehind waits until a signal is waiting for the pass under way.
func queuedBehind(t *testing.T, passes *networkPasses) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		passes.mutex.Lock()
		queued := passes.queued
		passes.mutex.Unlock()
		if queued {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the signal never waited for the pass under way")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSignalsDuringAPassLeaveOneMorePass(t *testing.T) {
	var passes networkPasses
	release := make(chan struct{})
	var runs atomic.Int32
	pass := func() {
		if runs.Add(1) == 1 {
			<-release
		}
	}
	var signals sync.WaitGroup
	signals.Go(func() { passes.signal(pass) })
	waitFor(t, "the first pass to run", func() bool { return runs.Load() != 0 })
	signals.Go(func() { passes.signal(pass) })
	queuedBehind(t, &passes)
	for range 3 {
		passes.signal(pass)
	}

	close(release)
	within.Wait(t, &signals, "the signals to return")

	if got := runs.Load(); got != 2 {
		t.Fatalf("%d passes ran", got)
	}
}

func TestClosingThePassesWaitsForTheOneUnderWayAndRefusesTheRest(t *testing.T) {
	var passes networkPasses
	release := make(chan struct{})
	finished := make(chan struct{})
	go passes.signal(func() {
		<-release
		close(finished)
	})
	waitFor(t, "the pass to take its turn", func() bool {
		if passes.turn.TryLock() {
			passes.turn.Unlock()
			return false
		}
		return true
	})
	closed := make(chan struct{})
	go func() {
		passes.close()
		close(closed)
	}()

	select {
	case <-closed:
		t.Fatal("the passes closed under a pass")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	within.Receive(t, closed, "the close to return")
	select {
	case <-finished:
	default:
		t.Fatal("the pass under way did not finish first")
	}
	if passes.await(func() { t.Error("a pass ran after the close") }) {
		t.Error("a closed queue took a pass")
	}
}

func TestASlowReadingOfTheNetworkLeftIsNotAppliedOverTheNextOne(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	left := netid.Network{Fingerprint: netid.Fingerprint{Transport: netid.TransportWiFi, Subnet: "192.168.1.0/24"}}
	next := netid.Network{Fingerprint: netid.Fingerprint{Transport: netid.TransportWiFi, Subnet: "10.0.0.0/24"}}
	reading := make(chan struct{})
	release := make(chan struct{})
	var reads atomic.Int32
	manager.readNetwork = func(uint64) netid.Network {
		if reads.Add(1) == 1 {
			close(reading)
			<-release
			return left
		}
		return next
	}

	var passes sync.WaitGroup
	passes.Go(manager.networkSettled)
	within.Receive(t, reading, "the first reading of the network")
	passes.Go(manager.networkSettled)
	queuedBehind(t, &manager.passes)
	close(release)
	within.Wait(t, &passes, "the passes to return")

	if got := manager.CurrentNetwork(); got != next {
		t.Fatalf("the machine is read as standing on %v", got)
	}
}

// flakySubscription refuses the first [refusals] attempts and hands out the
// notifications and the lost signal for the rest.
type flakySubscription struct {
	mutex    sync.Mutex
	refusals int
	attempts int
	notify   func()
	lose     func()
}

func (s *flakySubscription) subscribe(notify, lost func()) (func(), error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.attempts++
	if s.refusals > 0 {
		s.refusals--
		return nil, errors.New("the notifications were refused")
	}
	s.notify, s.lose = notify, lost
	return func() {}, nil
}

func (s *flakySubscription) hear() {
	s.mutex.Lock()
	notify := s.notify
	s.mutex.Unlock()
	notify()
}

func (s *flakySubscription) tried() int {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.attempts
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within.Bound); !done(); {
		if time.Now().After(deadline) {
			t.Fatalf("%s never happened", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// quickWatch is the network's timing with the waits a test needs.
func quickWatch(resubscribe, settle, settleLimit time.Duration) watchTiming {
	return watchTiming{firstResubscribe: resubscribe, settle: settle, settleLimit: settleLimit}
}

func TestARefusedSubscriptionIsAskedForAgainWhileTheNetworkIsLookedAt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		subscription := &flakySubscription{refusals: 2}
		var unheard atomic.Int32
		watch := watchNetworkBy(subscription.subscribe, quickWatch(time.Millisecond, time.Hour, time.Hour), func() {},
			func() { unheard.Add(1) }, func(time.Duration) {})
		defer watch.stop()

		waitFor(t, "a subscription after two refusals", func() bool { return subscription.tried() == 3 })

		if got := unheard.Load(); got != 2 {
			t.Errorf("the network was looked at %d times without notifications, want once per attempt", got)
		}
	})
}

func TestALostSubscriptionIsAskedForAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		subscription := &flakySubscription{}
		watch := watchNetworkBy(subscription.subscribe, quickWatch(time.Millisecond, time.Hour, time.Hour), func() {},
			func() {}, func(time.Duration) {})
		defer watch.stop()

		subscription.mutex.Lock()
		lose := subscription.lose
		subscription.mutex.Unlock()
		lose()

		waitFor(t, "a second subscription", func() bool { return subscription.tried() == 2 })
	})
}

func TestAStoppedWatchAsksForNothingMore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		subscription := &flakySubscription{refusals: 1}
		watch := watchNetworkBy(subscription.subscribe, quickWatch(20*time.Millisecond, time.Hour, time.Hour), func() {},
			func() {}, func(time.Duration) {})

		watch.stop()
		time.Sleep(60 * time.Millisecond)

		if tried := subscription.tried(); tried != 1 {
			t.Errorf("asked %d times after the stop, want only the first", tried)
		}
	})
}

func TestASubscriptionTakenAgainReadsTheNetworkItMissed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		subscription := &flakySubscription{refusals: 1}
		var settled atomic.Int32
		watch := watchNetworkBy(subscription.subscribe, quickWatch(time.Millisecond, time.Millisecond, time.Hour),
			func() { settled.Add(1) }, func() {}, func(time.Duration) {})
		defer watch.stop()

		waitFor(t, "a pass after the subscription was taken again", func() bool { return settled.Load() == 1 })
	})
}

func TestASubscriptionTakenAgainAsTheWatchStopsReadsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		subscription := &flakySubscription{refusals: 1}
		var settled atomic.Int32
		watch := watchNetworkBy(subscription.subscribe, quickWatch(time.Millisecond, 50*time.Millisecond, time.Hour),
			func() { settled.Add(1) }, func() {}, func(time.Duration) {})
		waitFor(t, "a second subscription", func() bool { return subscription.tried() == 2 })

		watch.stop()
		time.Sleep(100 * time.Millisecond)

		if got := settled.Load(); got != 0 {
			t.Errorf("%d passes after the stop", got)
		}
	})
}

// IP Helper's cancel waits for the callback under way, and the callback waits
// for the watch.
func TestASubscriptionArrivingAfterTheStopIsEndedWhileItsCallbackRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		subscribing, proceed, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
		subscribe := func(notify, _ func()) (func(), error) {
			if attempts.Add(1) == 1 {
				return nil, errors.New("the notifications were refused")
			}
			close(subscribing)
			<-proceed
			return func() {
				called := make(chan struct{})
				go func() {
					notify()
					close(called)
				}()
				<-called
				close(ended)
			}, nil
		}
		var settled atomic.Int32
		watch := watchNetworkBy(subscribe, quickWatch(time.Millisecond, time.Millisecond, time.Hour),
			func() { settled.Add(1) }, func() {}, func(time.Duration) {})
		<-subscribing

		watch.stop()
		close(proceed)

		select {
		case <-ended:
		case <-time.After(2 * time.Second):
			t.Fatal("the subscription that came after the stop was never ended")
		}
		time.Sleep(20 * time.Millisecond)
		if got := settled.Load(); got != 0 {
			t.Errorf("%d passes after the stop", got)
		}
	})
}

// keepHearing notifies the watch every few milliseconds until the test ends.
func keepHearing(t *testing.T, subscription *flakySubscription) {
	t.Helper()
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				subscription.hear()
			case <-done:
				return
			}
		}
	}()
	t.Cleanup(func() {
		close(done)
		<-finished
	})
}

func TestABurstThatNeverSettlesIsReadWithinTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		subscription := &flakySubscription{}
		settled := make(chan struct{}, 16)
		watch := watchNetworkBy(subscription.subscribe, quickWatch(time.Hour, 50*time.Millisecond, 200*time.Millisecond),
			func() { settled <- struct{}{} }, func() {}, func(time.Duration) {})
		defer watch.stop()
		began := time.Now()

		keepHearing(t, subscription)

		select {
		case <-settled:
			if waited := time.Since(began); waited < 150*time.Millisecond {
				t.Errorf("the burst was read after %v, before it ran out of its limit", waited)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a burst that never settled was never read")
		}
	})
}

func TestADecisionOwedAgainIsNotPutOffByABurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		subscription := &flakySubscription{}
		watch := watchNetworkBy(subscription.subscribe, quickWatch(time.Hour, time.Hour, time.Hour), func() {},
			func() {}, func(time.Duration) {})
		defer watch.stop()
		keepHearing(t, subscription)
		owed := make(chan struct{}, 1)

		watch.scheduleAfter(20*time.Millisecond, func() { owed <- struct{}{} })

		select {
		case <-owed:
		case <-time.After(2 * time.Second):
			t.Fatal("the decision owed again waited for the burst to settle")
		}
	})
}

func TestADecisionOwedLaterDoesNotPutOffOneOwedSooner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		watch := watchNetworkBy((&flakySubscription{}).subscribe, quickWatch(time.Hour, time.Hour, time.Hour), func() {},
			func() {}, func(time.Duration) {})
		defer watch.stop()
		owed := make(chan struct{}, 4)

		for range 2 {
			watch.scheduleAfter(20*time.Millisecond, func() { owed <- struct{}{} })
			watch.scheduleAfter(time.Hour, func() { owed <- struct{}{} })

			select {
			case <-owed:
			case <-time.After(2 * time.Second):
				t.Fatal("the decision owed sooner waited for the one owed later")
			}
		}
	})
}

func TestADecisionOwedAgainIsDroppedWithTheWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		watch := watchNetworkBy((&flakySubscription{}).subscribe, quickWatch(time.Hour, time.Hour, time.Hour), func() {},
			func() {}, func(time.Duration) {})
		var owed atomic.Int32
		watch.scheduleAfter(20*time.Millisecond, func() { owed.Add(1) })

		watch.stop()
		time.Sleep(60 * time.Millisecond)

		if got := owed.Load(); got != 0 {
			t.Errorf("a decision owed again ran %d times after the stop", got)
		}
	})
}

func TestAnOutgrownFirstHopTakesARestartOnlyOfASessionThatIsUp(t *testing.T) {
	const wanted = `{"protocol":"awg","reconnectOnNetworkChange":true}`
	for _, test := range []struct {
		name    string
		config  string
		state   State
		settled bool
		raised  bool
	}{
		{"up", wanted, StateConnected, true, true},
		{"looking for its server", wanted, StateReconnecting, true, true},
		{"still coming up", wanted, StateConnecting, false, false},
		{"up where restarts are not wanted", `{"protocol":"awg","reconnectOnNetworkChange":false}`, StateConnected, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := liveManager(t, &standing{state: test.state}, []byte(test.config))
			raised := make(chan []byte, 1)
			manager.startUnattended = func(raw []byte, _ startOrigin, _ int) error {
				raised <- raw
				return nil
			}

			if settled := manager.restartOutgrown(); settled != test.settled {
				t.Errorf("settled: %v, want %v", settled, test.settled)
			}
			if test.raised {
				within.Receive(t, raised, "the session raised again")
				return
			}
			manager.mutex.Lock()
			defer manager.mutex.Unlock()
			if manager.restarting {
				t.Error("a restart was taken")
			}
		})
	}
}
