package tunnel

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/within"
)

// watched is a session with its state stream collected.
func watched() (*inProcessSession, *[]State) {
	states := &[]State{}
	session := &inProcessSession{state: StateDisconnected, Name: "test"}
	session.OnState = func(snapshot Snapshot) { *states = append(*states, snapshot.State) }
	return session, states
}

func TestASessionIsRaisedOnceAtATime(t *testing.T) {
	session, states := watched()

	first, ok := session.begin(nil)
	if !ok {
		t.Fatal("the first session was refused")
	}
	if _, ok = session.begin(nil); ok {
		t.Fatal("a second session was raised over the first")
	}
	if got := *states; len(got) != 1 || got[0] != StateConnecting {
		t.Fatalf("states = %v, want one connecting", got)
	}

	if !session.raised(first.generation, func() {}) {
		t.Fatal("the session that was raised belonged to nobody")
	}
	if got := *states; got[len(got)-1] != StateConnected {
		t.Fatalf("states = %v, want connected last", got)
	}
}

func TestNothingOfAnOlderGenerationIsHeard(t *testing.T) {
	session, states := watched()

	first, _ := session.begin(nil)
	session.raised(first.generation, func() {})
	if _, ok := session.stopping(func() {}); !ok {
		t.Fatal("a session that was up would not stop")
	}
	before := len(*states)

	if session.current(first.generation) {
		t.Error("the stopped generation is still current")
	}
	session.noteState(first.generation, StateReconnecting, false)
	if session.failing(first.generation, errors.New("late"), func() {}) {
		t.Error("a failure of the session that was stopped was acted on")
	}
	if session.raised(first.generation, func() { t.Error("the old session was kept") }) {
		t.Error("the session that was stopped came up")
	}
	if got := *states; len(got) != before {
		t.Errorf("states = %v, want nothing after the stop", got)
	}
}

func TestAStarvedVerdictIsNewsAndEndsWithTheSession(t *testing.T) {
	var snapshots []Snapshot
	session := &inProcessSession{state: StateDisconnected, Name: "test"}
	session.OnState = func(snapshot Snapshot) { snapshots = append(snapshots, snapshot) }

	first, _ := session.begin(nil)
	session.raised(first.generation, func() {})
	session.noteState(first.generation, StateReconnecting, true)
	if last := snapshots[len(snapshots)-1]; !last.Starved {
		t.Fatal("a session judged starved was not told so")
	}
	before := len(snapshots)
	session.noteState(first.generation, StateReconnecting, false)
	if len(snapshots) == before || snapshots[len(snapshots)-1].Starved {
		t.Fatal("the verdict ending under the same state was not told")
	}

	session.noteState(first.generation, StateReconnecting, true)
	session.stopping(func() {})
	if session.Snapshot().Starved {
		t.Error("a session going down still reads as starved")
	}
	second, _ := session.begin(nil)
	session.raised(second.generation, func() {})
	if session.Snapshot().Starved {
		t.Error("the next session inherited the verdict")
	}
}

func TestAStopClosesTheLoopAndHandsBackTheWait(t *testing.T) {
	session, _ := watched()

	begun, _ := session.begin(nil)
	running, ok := session.stopping(func() {})
	if !ok {
		t.Fatal("a session that was coming up would not stop")
	}
	select {
	case <-begun.stop:
	default:
		t.Error("the loop was not told to stop")
	}
	if running != begun.running {
		t.Error("the stop handed back something other than the raising it has to wait for")
	}

	close(begun.running)
	done := make(chan struct{})
	go func() {
		session.awaitRun(running)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the wait outlived the goroutine it was waiting for")
	}

	// A stop of a session that was never raising anything waits for nothing.
	session.awaitRun(nil)
}

func TestWhatIsForgottenIsForgottenOnceThereIsNoSession(t *testing.T) {
	session, _ := watched()
	cleared := 0

	begun, _ := session.begin(nil)
	session.raised(begun.generation, func() {})
	session.settle(StateReconnecting, func() { cleared++ })
	if cleared != 0 {
		t.Error("a session that is still there forgot what it holds")
	}

	session.settle(StateDisconnected, func() { cleared++ })
	if cleared != 1 {
		t.Errorf("cleared %d times, want once", cleared)
	}
	if snapshot := session.Snapshot(); snapshot.ConnectedFor != 0 {
		t.Errorf("a session that is down has been up for %v", snapshot.ConnectedFor)
	}
}

func TestASnapshotCarriesWhatTheControllerAdds(t *testing.T) {
	session, _ := watched()
	session.Describe = func(snapshot *Snapshot) {
		snapshot.Proxy = ProxyState{Shared: true}
	}

	if snapshot := session.Snapshot(); !snapshot.Proxy.Shared {
		t.Error("the snapshot lost what the controller added to it")
	}
}

func TestAFailureCarriesItsReasonOnce(t *testing.T) {
	session, _ := watched()
	reasons := []error{}
	session.OnError = func(err error) { reasons = append(reasons, err) }

	begun, _ := session.begin(nil)
	if !session.failing(begun.generation, ErrAdapterFailed, func() {}) {
		t.Fatal("the failure of the session that was coming up was not acted on")
	}
	if session.failing(begun.generation, ErrStartFailed, func() {}) {
		t.Error("the same session failed twice")
	}
	if len(reasons) != 1 || !errors.Is(reasons[0], ErrAdapterFailed) {
		t.Errorf("reasons = %v, want the adapter alone", reasons)
	}
}

func TestAStopDuringAFailureLeavesTheNextSessionAlone(t *testing.T) {
	session, _ := watched()

	failed, _ := session.begin(nil)
	session.failing(failed.generation, ErrStartFailed, func() {})
	if _, stopping := session.stopping(func() {}); stopping {
		t.Fatal("a stop took over a session that was already failing")
	}
	session.settle(StateDisconnected, nil)

	if _, begun := session.begin(nil); !begun {
		t.Fatal("the next session did not begin")
	}
	if got := session.Snapshot().State; got != StateConnecting {
		t.Errorf("the next session is %s, want %s", got, StateConnecting)
	}
}

// abandoned is a session whose stop gave up waiting on a raise that has not
// returned, and the next raise begun over it.
func abandoned(t *testing.T) (session *inProcessSession, first, next attempt) {
	t.Helper()
	session, _ = watched()
	first, _ = session.begin(nil)
	if !session.awaitPrevious(first) {
		t.Fatal("the first raise waited for one before it")
	}
	if _, ok := session.stopping(func() {}); !ok {
		t.Fatal("a session that was coming up would not stop")
	}
	session.settle(StateDisconnected, nil)
	next, ok := session.begin(nil)
	if !ok {
		t.Fatal("the next session did not begin")
	}
	return session, first, next
}

func TestTheNextRaiseWaitsForTheOneAStopGaveUpOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session, first, next := abandoned(t)

		waited := make(chan bool, 1)
		go func() { waited <- session.awaitPrevious(next) }()
		synctest.Wait()
		select {
		case <-waited:
			t.Fatal("the next raise went ahead while the one before it was still building")
		default:
		}

		close(first.running)
		if ahead := <-waited; !ahead {
			t.Error("the next raise gave up once the one before it had returned")
		}
		close(next.running)
	})
}

func TestAStopLetsGoOfARaiseWaitingForTheOneBefore(t *testing.T) {
	session, _, next := abandoned(t)

	waited := make(chan bool)
	go func() { waited <- session.awaitPrevious(next) }()
	session.stopping(func() {})
	select {
	case ahead := <-waited:
		if ahead {
			t.Error("a stopped raise went ahead")
		}
	case <-time.After(2 * time.Second):
		t.Error("the stop did not reach a raise waiting for the one before it")
	}
}

// The same session object raises the next session, so the end of the last one
// is heard before the next one begins.
func TestTheNextRaiseBeginsOnceTheEndOfTheLastIsHeard(t *testing.T) {
	session := &inProcessSession{state: StateDisconnected, Name: "test"}
	first, _ := session.begin(nil)
	session.raised(first.generation, func() {})
	down := make(chan struct{})
	release := make(chan struct{})
	session.OnState = func(snapshot Snapshot) {
		if snapshot.State == StateDisconnected {
			close(down)
			<-release
		}
	}
	go session.settle(StateDisconnected, nil)
	within.Receive(t, down, "the end of the last raise to be heard")

	begun := make(chan bool, 1)
	go func() {
		_, ok := session.begin(nil)
		begun <- ok
	}()
	select {
	case <-begun:
		close(release)
		t.Fatal("the next raise began before the end of the last was heard")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case ok := <-begun:
		if !ok {
			t.Error("the next raise was refused")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the next raise never began")
	}
}

// A raise called off while it waited returns at once. The one after it still
// waits for the raise that had not.
func TestARaiseCalledOffWhileWaitingKeepsTheNextBehindTheOneBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session, _ := watched()
		first, _ := session.begin(nil)
		firstHolds := make(chan struct{})
		session.raise(first, func(int, error) {}, func() { <-firstHolds })
		session.stopping(func() {})
		session.settle(StateDisconnected, nil)

		called, _ := session.begin(nil)
		session.raise(called, func(int, error) {}, func() { t.Error("the raise called off went ahead") })
		session.stopping(func() {})
		<-called.running
		session.settle(StateDisconnected, nil)

		next, _ := session.begin(nil)
		ran := make(chan struct{})
		session.raise(next, func(int, error) {}, func() { close(ran) })
		synctest.Wait()
		select {
		case <-ran:
			t.Fatal("the next raise went ahead while the first was still building")
		default:
		}
		close(firstHolds)
		<-ran
	})
}
