package tunnel

import (
	"context"
	"sync"
	"time"

	"verqis-service/internal/logging"
)

// inProcessStopGrace bounds a stop's wait for a session still coming up, the
// adapter alone getting fifteen seconds. Past it the start finishes on its own.
const inProcessStopGrace = 25 * time.Second

// inProcessSession is the frame shared by the XRay tunnel and the proxy port:
// both are raised on a goroutine over a per-process engine. Controllers hand it
// what to let go of under the mutex and what to close outside it.
type inProcessSession struct {
	// What the manager is told. Set before anything is raised.
	OnState      func(Snapshot)
	OnStatistics func(Statistics)
	OnError      func(error)

	// Describe adds to a snapshot and is called with the mutex held.
	Describe func(*Snapshot)

	// Name labels the session in the log.
	Name string

	mutex sync.Mutex
	// settling holds a raise off until the manager has heard the previous session go down.
	settling sync.Mutex
	state    State
	since    time.Time
	starved  bool

	// generation is the session a goroutine still speaks for, a stop moves it on.
	generation int

	// Closed to tell the loop that reports counters to stop.
	stop chan struct{}

	// cancel ends the context of the attempt [stop] belongs to.
	cancel context.CancelFunc

	// running is closed when the raising goroutine returns, a stop waits for it.
	running chan struct{}
	// released is closed once that raise and every one before it have returned.
	released chan struct{}
}

// attempt is one raising of a session: which generation it is, what tells it to
// stop, what says it has finished coming up, and the raise before it.
type attempt struct {
	generation int
	ctx        context.Context
	stop       chan struct{}
	running    chan struct{}
	previous   <-chan struct{}
}

// begin claims the right to raise a session, or answers false where one is
// already up. [prepare] runs under the mutex, which is where a controller writes
// down what it has just been asked for.
func (s *inProcessSession) begin(prepare func()) (attempt, bool) {
	s.settling.Lock()
	defer s.settling.Unlock()
	s.mutex.Lock()
	if s.state != StateDisconnected {
		s.mutex.Unlock()
		return attempt{}, false
	}
	s.generation++
	s.state = StateConnecting
	s.since = time.Time{}
	s.starved = false
	if prepare != nil {
		prepare()
	}
	previous := s.released
	ctx, cancel := context.WithCancel(context.Background())
	s.stop, s.cancel = make(chan struct{}), cancel
	s.running, s.released = make(chan struct{}), make(chan struct{})
	begun := attempt{generation: s.generation, ctx: ctx, stop: s.stop, running: s.running, previous: previous}
	go releaseAfter(begun.running, previous, s.released)
	snapshot := s.snapshotLocked()
	s.mutex.Unlock()
	s.emitState(snapshot)
	return begun, true
}

func releaseAfter(running <-chan struct{}, previous <-chan struct{}, released chan<- struct{}) {
	<-running
	if previous != nil {
		<-previous
	}
	close(released)
}

// raised marks the session of [generation] up, [keep] being where the controller
// writes down what it has raised. False is a session this process has already
// moved past, and then what was built is the caller's to close.
func (s *inProcessSession) raised(generation int, keep func()) bool {
	s.mutex.Lock()
	if s.generation != generation {
		s.mutex.Unlock()
		return false
	}
	keep()
	s.state = StateConnected
	s.since = time.Now()
	snapshot := s.snapshotLocked()
	s.mutex.Unlock()
	// Outside the mutex: the manager may re-enter from the callback.
	s.emitState(snapshot)
	return true
}

func (s *inProcessSession) current(generation int) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.generation == generation
}

// noteState moves a live session between connected and reconnecting. Whether to
// restart is decided above.
func (s *inProcessSession) noteState(generation int, state State, starved bool) {
	s.mutex.Lock()
	if s.generation != generation || s.state == state && s.starved == starved {
		s.mutex.Unlock()
		return
	}
	s.state = state
	s.starved = starved
	snapshot := s.snapshotLocked()
	s.mutex.Unlock()
	s.emitState(snapshot)
}

// stopping moves the session to disconnecting and returns what to wait for, or
// false when nothing runs. [take] runs under the mutex, closing what it took is
// the caller's.
func (s *inProcessSession) stopping(take func()) (<-chan struct{}, bool) {
	s.mutex.Lock()
	if s.state == StateDisconnected || s.state == StateDisconnecting {
		s.mutex.Unlock()
		return nil, false
	}
	s.generation++
	s.state = StateDisconnecting
	take()
	running := s.running
	s.closeStopLocked()
	snapshot := s.snapshotLocked()
	s.mutex.Unlock()
	s.emitState(snapshot)
	return running, true
}

// failing ends the session of [generation], answering whether this call ended it.
// [take] runs under the mutex. Disconnecting keeps a concurrent stop off the next
// session.
func (s *inProcessSession) failing(generation int, reason error, take func()) bool {
	s.mutex.Lock()
	if s.generation != generation {
		s.mutex.Unlock()
		return false
	}
	s.generation++
	s.state = StateDisconnecting
	take()
	s.closeStopLocked()
	snapshot := s.snapshotLocked()
	s.mutex.Unlock()

	if s.OnError != nil {
		s.OnError(reason)
	}
	s.emitState(snapshot)
	return true
}

// takeDown takes the session down off the caller's goroutine: [take] lets go of
// what the controller holds, under the mutex, [release] closes it, and [down]
// settles even after a panic, or "disconnecting" never ends.
func (s *inProcessSession) takeDown(take, release, down func()) {
	running, ok := s.stopping(take)
	if !ok {
		return
	}
	go func() {
		defer func() {
			if reason := recover(); reason != nil {
				logging.ReportPanic("stopping "+s.Name, reason)
				down()
			}
		}()
		release()
		s.awaitRun(running)
		down()
	}()
}

// fail is [inProcessSession.failing] followed by the release and the settling
// the stop does.
func (s *inProcessSession) fail(generation int, reason error, take, release, down func()) {
	if !s.failing(generation, reason, take) {
		return
	}
	release()
	down()
}

// awaitRun waits for the raising goroutine, as reporting disconnected earlier
// would let the next start build a second stack.
func (s *inProcessSession) awaitRun(running <-chan struct{}) {
	if running == nil {
		return
	}
	select {
	case <-running:
	case <-time.After(inProcessStopGrace):
		logging.Printf("%s: the session that was coming up has not finished", s.Name)
	}
}

// raise runs [run] off the caller's goroutine once the raise before [begun] has
// returned, and fails the attempt through [fail] when that never comes.
func (s *inProcessSession) raise(begun attempt, fail func(generation int, reason error), run func()) {
	go func() {
		defer close(begun.running)
		if !s.awaitPrevious(begun) {
			fail(begun.generation, ErrStartFailed)
			return
		}
		run()
	}()
}

// awaitPrevious holds a raise until every one before it has returned, as a stale
// one still closes the process-wide adapter, routes and proxy it built. False is
// a stop meanwhile, or a previous raise that never returns.
func (s *inProcessSession) awaitPrevious(begun attempt) bool {
	if begun.previous == nil {
		return true
	}
	select {
	case <-begun.previous:
		return true
	case <-begun.stop:
		return false
	case <-time.After(inProcessStopGrace):
		logging.Printf("%s: the session before this one is still coming up", s.Name)
		return false
	}
}

// settle puts the state down, [clear] being what the controller forgets once
// there is no session at all.
func (s *inProcessSession) settle(state State, clear func()) {
	s.settling.Lock()
	defer s.settling.Unlock()
	s.mutex.Lock()
	s.state = state
	s.since = time.Time{}
	if state == StateDisconnected && clear != nil {
		clear()
	}
	snapshot := s.snapshotLocked()
	s.mutex.Unlock()
	s.emitState(snapshot)
}

func (s *inProcessSession) closeStopLocked() {
	if s.stop != nil {
		close(s.stop)
		s.stop = nil
	}
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
}

func (s *inProcessSession) Snapshot() Snapshot {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.snapshotLocked()
}

func (s *inProcessSession) snapshotLocked() Snapshot {
	snapshot := Snapshot{State: s.state}
	snapshot.Starved = s.starved && (s.state == StateConnected || s.state == StateReconnecting)
	if !s.since.IsZero() {
		snapshot.ConnectedFor = time.Since(s.since)
	}
	if s.Describe != nil {
		s.Describe(&snapshot)
	}
	return snapshot
}

func (s *inProcessSession) sample(statistics Statistics) {
	if s.OnStatistics != nil {
		s.OnStatistics(statistics)
	}
}

func (s *inProcessSession) emitState(snapshot Snapshot) {
	if s.OnState != nil {
		s.OnState(snapshot)
	}
}
