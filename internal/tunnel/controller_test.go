package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/parktest"
	"verqis-service/internal/route"
	"verqis-service/internal/within"
)

var raised = time.Date(2026, 9, 13, 0, 8, 0, 0, time.UTC)

func TestARunningServiceWithNoHandshakeIsStillConnecting(t *testing.T) {
	state, err := stateOf(raised, time.Time{}, time.Time{}, raised.Add(time.Minute))

	if state != StateConnecting || err != nil {
		t.Errorf("got %s, %v", state, err)
	}
}

func TestNoHandshakeWithinTheTimeoutEndsTheSession(t *testing.T) {
	state, err := stateOf(raised, time.Time{}, time.Time{}, raised.Add(handshakeTimeout+time.Second))

	if state != StateConnecting || !errors.Is(err, ErrHandshakeTimeout) {
		t.Errorf("got %s, %v", state, err)
	}
}

func TestALateHandshakeIsConnected(t *testing.T) {
	handshake := raised.Add(handshakeTimeout - time.Second)
	state, err := stateOf(raised, handshake, time.Time{}, raised.Add(handshakeTimeout+time.Minute))

	if state != StateConnected || err != nil {
		t.Errorf("got %s, %v", state, err)
	}
}

func TestAHandshakeOlderThanTheGraceIsReconnecting(t *testing.T) {
	handshake := raised.Add(time.Second)
	state, err := stateOf(raised, handshake, time.Time{}, handshake.Add(handshakeGrace+time.Second))

	if state != StateReconnecting || err != nil {
		t.Errorf("got %s, %v", state, err)
	}
}

func TestAHandshakeOlderThanTheGraceOnlyBySleepIsConnected(t *testing.T) {
	handshake := raised.Add(time.Second)
	awake := handshake.Add(8 * time.Hour)
	state, err := stateOf(raised, handshake, awake, awake.Add(time.Minute))

	if state != StateConnected || err != nil {
		t.Errorf("got %s, %v", state, err)
	}
}

func TestNoHandshakeWithinTheGraceAfterWakingIsReconnecting(t *testing.T) {
	handshake := raised.Add(time.Second)
	awake := handshake.Add(8 * time.Hour)
	state, err := stateOf(raised, handshake, awake, awake.Add(handshakeGrace+time.Second))

	if state != StateReconnecting || err != nil {
		t.Errorf("got %s, %v", state, err)
	}
}

func TestASleepWhileConnectingIsNoHandshakeTimeout(t *testing.T) {
	awake := raised.Add(8 * time.Hour)
	state, err := stateOf(raised, time.Time{}, awake, awake.Add(time.Minute))

	if state != StateConnecting || err != nil {
		t.Errorf("got %s, %v", state, err)
	}
}

// lookingCarrier stands for a carrier whose lookup only ends with its session.
type lookingCarrier struct {
	carrier
	asking  chan struct{}
	created bool
}

func (l *lookingCarrier) resolve(ctx context.Context, _ []string) error {
	close(l.asking)
	<-ctx.Done()
	return nil
}

func (l *lookingCarrier) create() error {
	l.created = true
	return nil
}

func TestAStopEndsTheLookupOfTheSessionComingUp(t *testing.T) {
	looking := &lookingCarrier{asking: make(chan struct{})}
	controller := &Controller{carrier: looking}
	controller.mutex.Lock()
	generation := controller.nextGenerationLocked()
	controller.mutex.Unlock()
	done := make(chan bool, 1)
	go func() {
		started, err := controller.create(generation)
		done <- started || err != nil
	}()

	within.Receive(t, looking.asking, "the lookup to be asked")
	controller.mutex.Lock()
	controller.nextGenerationLocked()
	controller.mutex.Unlock()

	select {
	case raised := <-done:
		if raised || looking.created {
			t.Fatal("the session left behind went on to raise the engine")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup outlived the stop")
	}
}

// refusingCarrier turns every start down before the session's goroutine, so
// the session settles at once.
type refusingCarrier struct{ carrier }

func (refusingCarrier) raiseOpen(bool)                  {}
func (refusingCarrier) followUplink() (bool, error)     { return false, nil }
func (refusingCarrier) prepare(*wgConfig, *Entry) error { return errors.New("no room for the config") }
func (refusingCarrier) remove() error                   { return nil }

// The manager takes a session's policy down on hearing it go, so a start let
// in before that would have the next session's policy taken down.
func TestTheNextStartWaitsUntilTheEndOfTheLastIsHeard(t *testing.T) {
	controller, err := NewController("verqis-service.exe")
	if err != nil {
		t.Fatal(err)
	}
	controller.carrier = refusingCarrier{}
	controller.state = StateConnected
	var heardMutex sync.Mutex
	var heard []State
	down := make(chan struct{})
	release := make(chan struct{})
	controller.OnState = func(snapshot Snapshot) {
		heardMutex.Lock()
		heard = append(heard, snapshot.State)
		first := len(heard) == 1
		heardMutex.Unlock()
		if first {
			close(down)
			<-release
		}
	}
	go controller.settle(StateDisconnected)
	within.Receive(t, down, "the end of the last session to be heard")

	started := make(chan error, 1)
	returned := make(chan struct{})
	go func() {
		started <- controller.Start(context.Background(), []byte(awgClientJSON()))
		close(returned)
	}()
	// A start let in waits too, but only once it has said it is connecting.
	parktest.Wait(t, "(*Controller).Start(", returned)
	heardMutex.Lock()
	early := slices.Clone(heard)
	heardMutex.Unlock()
	close(release)
	if !slices.Equal(early, []State{StateDisconnected}) {
		t.Errorf("heard %v before the end of the last session was taken in", early)
	}
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("the start answered %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the start never went ahead")
	}

	heardMutex.Lock()
	defer heardMutex.Unlock()
	if len(heard) < 2 || heard[0] != StateDisconnected || heard[1] != StateConnecting {
		t.Errorf("heard %v, want the last session down before the next one connecting", heard)
	}
}

// unresolvedCarrier is a server whose name nothing answers.
type unresolvedCarrier struct{ refusingCarrier }

func (unresolvedCarrier) prepare(*wgConfig, *Entry) error { return nil }
func (unresolvedCarrier) resolve(context.Context, []string) error {
	return fmt.Errorf("%w: a peer", ErrServerUnresolved)
}

func TestAServerNameNothingResolvedEndsTheSessionByItsOwnReason(t *testing.T) {
	controller, err := NewController("verqis-service.exe")
	if err != nil {
		t.Fatal(err)
	}
	controller.carrier = unresolvedCarrier{}
	heard := make(chan error, 1)
	controller.OnError = func(reason error) { heard <- reason }

	if err := controller.Start(context.Background(), []byte(awgClientJSON())); err != nil {
		t.Fatalf("the start answered %v", err)
	}
	select {
	case reason := <-heard:
		if !errors.Is(reason, ErrServerUnresolved) {
			t.Errorf("the session ended with %v", reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session never ended")
	}
}

// stuckCarrier is an engine that refuses to go [refusals] times.
type stuckCarrier struct {
	refusingCarrier
	mutex    sync.Mutex
	refusals int
	removes  int
}

func (s *stuckCarrier) remove() error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.removes++
	if s.refusals > 0 {
		s.refusals--
		return errors.New("it did not stop, state 2")
	}
	return nil
}

func (s *stuckCarrier) removed() int {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.removes
}

// stoppedOver stops a connected session on [stuck] and answers once the stop
// has settled, with the retries it scheduled.
func stoppedOver(t *testing.T, stuck *stuckCarrier) (*Controller, *[]func()) {
	t.Helper()
	controller, err := NewController("verqis-service.exe")
	if err != nil {
		t.Fatal(err)
	}
	controller.carrier = stuck
	controller.state = StateConnected
	var waitingMutex sync.Mutex
	waiting := &[]func(){}
	controller.owedRemoval.Schedule = func(_ time.Duration, again func()) {
		waitingMutex.Lock()
		defer waitingMutex.Unlock()
		*waiting = append(*waiting, again)
	}
	down := make(chan struct{})
	controller.OnState = func(snapshot Snapshot) {
		if snapshot.State == StateDisconnected {
			close(down)
		}
	}
	controller.Stop()
	select {
	case <-down:
	case <-time.After(5 * time.Second):
		t.Fatal("the stop never settled")
	}
	controller.OnState = nil
	return controller, waiting
}

func TestAnEngineAStopLeftIsTakenAwayAgain(t *testing.T) {
	stuck := &stuckCarrier{refusals: 2}
	controller, waiting := stoppedOver(t, stuck)

	runRetries(waiting)

	if stuck.removed() != 3 || controller.owedRemoval.owed() {
		t.Errorf("removed %d times, still owed %v; want it taken away by the retries",
			stuck.removed(), controller.owedRemoval.owed())
	}
}

func TestTheNextStartTakesOverAnEngineAStopLeft(t *testing.T) {
	stuck := &stuckCarrier{refusals: 1}
	controller, waiting := stoppedOver(t, stuck)

	controller.mutex.Lock()
	controller.nextGenerationLocked()
	controller.mutex.Unlock()
	runRetries(waiting)

	if stuck.removed() != 1 || controller.owedRemoval.owed() {
		t.Errorf("removed %d times, still owed %v under the next session",
			stuck.removed(), controller.owedRemoval.owed())
	}
}

// lateWatch is an engine that runs from [from] on.
type lateWatch struct{ from time.Time }

func (w lateWatch) phase() (carrierPhase, error) {
	if time.Now().Before(w.from) {
		return phaseStarting, nil
	}
	return phaseRunning, nil
}

func (lateWatch) close() {}

type lateCarrier struct {
	carrier
	from time.Time
}

func (c lateCarrier) watch() carrierWatch { return lateWatch{from: c.from} }

// The routes go in from there, and a whole pass is a second of traffic past the tunnel.
func TestAnEngineThatStartedRunningIsNoticedBetweenTwoPasses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		controller := &Controller{carrier: lateCarrier{from: started.Add(1150 * time.Millisecond)}}
		controller.findAdapterBy = func(time.Duration) (*route.Adapter, error) {
			return nil, route.ErrNoAdapter
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = controller.monitor(0)
		}()

		time.Sleep(1300 * time.Millisecond)
		synctest.Wait()
		controller.mutex.Lock()
		seen := controller.running
		controller.nextGenerationLocked()
		controller.mutex.Unlock()
		<-done

		if seen.IsZero() {
			t.Error("150 ms after it started the engine is still not seen")
		}
	})
}

// uapiWithHandshake serves the counters of a session whose last handshake was at [handshake].
func uapiWithHandshake(t *testing.T, handshake time.Time) *uapiConnection {
	t.Helper()
	ours, theirs := net.Pipe()
	t.Cleanup(func() { ours.Close(); theirs.Close() })
	go func() {
		reader := bufio.NewReader(theirs)
		for {
			if line, err := reader.ReadString('\n'); err != nil {
				return
			} else if line != "\n" {
				continue
			}
			fmt.Fprintf(theirs, "public_key=%s\nlast_handshake_time_sec=%d\nlast_handshake_time_nsec=0\nerrno=0\n\n",
				strings.Repeat("1", 64), handshake.Unix())
		}
	}()
	return &uapiConnection{readings: &uapiConnection{connection: ours, reader: bufio.NewReader(ours)}}
}

func TestTheFirstLookAfterASleepIsNoSilence(t *testing.T) {
	for _, entry := range []struct {
		name  string
		looks time.Duration
		want  State
	}{
		{"a machine that slept", 5 * time.Minute, StateConnected},
		{"a server that went silent", time.Second, StateReconnecting},
	} {
		t.Run(entry.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				controller, err := NewController("")
				if err != nil {
					t.Fatal(err)
				}
				controller.running, controller.state = time.Now(), StateConnected
				uapi := uapiWithHandshake(t, time.Now())
				var clock wallClock
				for past := time.Duration(0); past < 5*time.Minute; past += entry.looks {
					clock.read(time.Now())
					time.Sleep(entry.looks)
				}

				if err := controller.observe(0, uapi, &bypassMeter{}, &portWatch{}, &clock); err != nil {
					t.Fatal(err)
				}

				if state := controller.Snapshot().State; state != entry.want {
					t.Errorf("the session is %s, want %s", state, entry.want)
				}
			})
		})
	}
}
