package tunnel

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/within"

	"verqis.local/netkit/resolverprobe"
	"verqis.local/wgextras"
)

// Long enough for a loaded machine, short enough that a timer that never fires
// is not taken for a slow one.
const resumeGrace = 2 * time.Second

// A config nothing can run, so no real tunnel service is installed.
var unrunnableConfig = []byte(`{"protocol": "openvpn"}`)

type recordingFilters struct {
	events   []string
	standing killswitch.Persisted
}

func (f *recordingFilters) Block(killswitch.Plan, []string) error {
	f.events = append(f.events, "block")
	return nil
}

func (f *recordingFilters) PermitNetworks([]netip.Prefix) {}

func (f *recordingFilters) PermitAnswer(netip.Prefix) error { return nil }

func (f *recordingFilters) ForgetAnswers([]netip.Prefix) {}

func (f *recordingFilters) RetainAnswers([]netip.Prefix) {}

func (f *recordingFilters) Installed() killswitch.Installed {
	return killswitch.Installed{}
}

func (f *recordingFilters) Standing() (killswitch.Persisted, error) {
	return f.standing, nil
}

func (f *recordingFilters) SessionStanding() (killswitch.Persisted, bool, error) {
	return killswitch.Persisted{}, false, nil
}

func (f *recordingFilters) Release() error {
	f.events = append(f.events, "release")
	return nil
}

// standing is a session that is simply up, something to pause. The manager
// reads it from its own goroutines while a test moves it.
type standing struct {
	mutex sync.Mutex
	state State
}

func (s *standing) set(state State) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.state = state
}

func (s *standing) Start(context.Context, []byte) error { return nil }
func (s *standing) Stop()                               { s.set(StateDisconnected) }
func (s *standing) Snapshot() Snapshot {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return Snapshot{State: s.state}
}

func (s *standing) Reset()                           {}
func (s *standing) adapterLUID() uint64              { return 0 }
func (s *standing) ruleDestinations() []netip.Prefix { return nil }
func (s *standing) roams() bool                      { return false }
func (s *standing) rebindToNetwork()                 {}
func (s *standing) setHopPlan(wgextras.HopPlan)      {}
func (s *standing) setCoverPlan(TrafficCover)        {}
func (s *standing) raiseBeside(uint64)               {}
func (s *standing) admitBeside() (func(), error)     { return func() {}, nil }
func (s *standing) standAlone()                      {}
func (s *standing) reconfigure(context.Context, []byte, liveChange) (LiveAnswer, error) {
	return LiveAnswer{}, nil
}

func (s *standing) lookupInTunnel(context.Context, string, netip.AddrPort) (resolverprobe.Side, error) {
	return resolverprobe.Side{}, ErrCannotProbe
}

func (s *standing) checkResolver(context.Context, netip.Addr, resolverprobe.Transport) (resolverprobe.Verdict, error) {
	return resolverprobe.Verdict{}, ErrCannotProbe
}

func (s *standing) resolverAnswers(context.Context, netip.Addr, bool) (bool, error) {
	return false, ErrCannotProbe
}

func (s *standing) explainRoute(string, []netip.Addr) (RouteAnswer, error) {
	return RouteAnswer{}, ErrNoRouteAnswer
}

func (s *standing) killSwitchState() killswitch.TunnelState {
	return killswitch.TunnelState{}
}

func (s *standing) serverEndpoint() netip.Addr { return netip.Addr{} }

func (s *standing) handshakeHistory() HandshakeHistory { return HandshakeHistory{} }

func (s *standing) resolverActivity() dnsroute.Activity {
	return dnsroute.Activity{}
}

func (s *standing) resolverCounts() dnsroute.Counts { return dnsroute.Counts{} }

// slowToStop is a session whose stop, like an engine's, returns before it is down.
type slowToStop struct{ standing }

func (s *slowToStop) Stop() { s.set(StateDisconnecting) }

// pausedManager holds a session, with a kill switch only the test sees.
func pausedManager(t *testing.T, mode killswitch.Mode) (*Manager, *recordingFilters) {
	t.Helper()
	filters := &recordingFilters{}
	manager, _ := managerWithFilters(t, filters)
	if mode != killswitch.Off {
		manager.killSwitch.SetMode(mode, []string{"1.1.1.1"})
	}
	manager.config = unrunnableConfig
	manager.active = &standing{state: StateConnected}
	return manager, filters
}

func TestAPauseComesBackOnTime(t *testing.T) {
	returned := make(chan struct{})
	var timer pause
	timer.arm(time.Now().Add(20*time.Millisecond), func(uint64) { close(returned) })

	select {
	case <-returned:
	case <-time.After(resumeGrace):
		t.Fatal("the pause never came back")
	}
}

func TestAPauseThatEndedDoesNotComeBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		returned := make(chan struct{}, 1)
		var timer pause
		timer.arm(time.Now().Add(20*time.Millisecond), func(uint64) { returned <- struct{}{} })

		if !timer.end() {
			t.Fatal("ending an armed pause said there was none")
		}
		if !timer.deadline().IsZero() {
			t.Error("the moment survived the pause it belonged to")
		}

		select {
		case <-returned:
			t.Fatal("a pause that was ended raised the tunnel anyway")
		case <-time.After(200 * time.Millisecond):
		}

		if timer.end() {
			t.Error("ending a pause twice said there was one both times")
		}
	})
}

func TestAPauseWithNothingToReturnToIsRefused(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	if err := manager.Pause(time.Now().Add(time.Minute), true); err != ErrNothingToPause {
		t.Fatalf("error = %v, want %v", err, ErrNothingToPause)
	}
	if !manager.PausedUntil().IsZero() {
		t.Error("a refused pause armed a timer")
	}
}

func TestAPauseOverASessionThatIsDownIsRefused(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Strict)
	manager.active = &standing{state: StateDisconnected}

	if err := manager.Pause(time.Now().Add(time.Hour), true); err != ErrNothingToPause {
		t.Fatalf("error = %v, want %v", err, ErrNothingToPause)
	}
	if !manager.PausedUntil().IsZero() {
		t.Error("a refused pause armed a timer")
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode = %q, want the refused pause to have left it alone", mode)
	}
	if got := filters.events; len(got) != 1 {
		t.Errorf("filters did %v, want the strict mode and nothing else", got)
	}
}

// failedSession was ended by the engine, as behind a captive portal.
func failedSession(t *testing.T) (*Manager, *recordingFilters) {
	t.Helper()
	manager, filters := pausedManager(t, killswitch.Strict)
	manager.active = manager.wireGuard
	manager.wireGuard.OnError(ErrHandshakeTimeout)
	manager.active = &standing{state: StateDisconnected}
	return manager, filters
}

func TestAPauseOverAFailedSessionOpensTheNetwork(t *testing.T) {
	manager, _ := failedSession(t)

	if err := manager.Pause(time.Now().Add(5*time.Minute), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode during the pause = %q, want %q", mode, killswitch.Off)
	}
}

func TestAPauseOverASessionStillConnectingIsTaken(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.active = &standing{state: StateConnecting}

	if err := manager.Pause(time.Now().Add(5*time.Minute), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if manager.PausedUntil().IsZero() {
		t.Error("the pause armed no timer")
	}
}

func TestAStopAfterAFailureLeavesNothingToPause(t *testing.T) {
	manager, _ := failedSession(t)
	manager.Stop(false)

	if err := manager.Pause(time.Now().Add(5*time.Minute), true); err != ErrNothingToPause {
		t.Fatalf("error = %v, want %v", err, ErrNothingToPause)
	}
}

func TestAPauseThatIsAlreadyOverIsRefused(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)

	for name, until := range map[string]time.Time{
		"in the past": time.Now().Add(-time.Hour),
		"now":         time.Now(),
		"a moment on": time.Now().Add(500 * time.Millisecond),
	} {
		t.Run(name, func(t *testing.T) {
			if err := manager.Pause(until, true); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("error = %v, want %v", err, ErrInvalidConfig)
			}
			if !manager.PausedUntil().IsZero() {
				t.Error("a refused pause armed a timer")
			}
			if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
				t.Errorf("mode = %q, want the refused pause to have left it alone", mode)
			}
		})
	}
}

func TestPauseOpensTheStrictModeAndPutsItBack(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Strict)
	if got := filters.events; len(got) != 1 || got[0] != "block" {
		t.Fatalf("the strict mode installed %v", got)
	}

	until := time.Now().Add(time.Hour)
	if err := manager.Pause(until, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode during the pause = %q, want %q", mode, killswitch.Off)
	}
	if got := manager.PausedUntil(); !got.Equal(until) {
		t.Errorf("paused until %v, want %v", got, until)
	}

	manager.CancelPause()
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode after the pause = %q, want %q", mode, killswitch.Strict)
	}
	if _, allowed := manager.killSwitch.Choice(); len(allowed) != 1 {
		t.Errorf("restored with %d allowed resolvers, want 1", len(allowed))
	}
	want := []string{"block", "release", "block"}
	if got := filters.events; len(got) != len(want) {
		t.Fatalf("filters did %v, want %v", got, want)
	}
}

func TestAModeChosenDuringAPauseOutlivesIt(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	manager.SetKillSwitch(string(killswitch.Soft), []string{"9.9.9.9"}, nil)
	manager.CancelPause()

	if mode := manager.killSwitch.Mode(); mode != killswitch.Soft {
		t.Errorf("mode after the pause = %q, want %q", mode, killswitch.Soft)
	}
	if saved, _ := manager.killSwitchStore.Load(); saved.Mode != killswitch.Soft {
		t.Errorf("mode written down = %q, want %q", saved.Mode, killswitch.Soft)
	}
}

func TestRestatingTheModeDuringAPauseKeepsTheNetworkOpen(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	manager.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, nil)

	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode during the pause = %q, want %q", mode, killswitch.Off)
	}
	manager.CancelPause()
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode after the pause = %q, want %q", mode, killswitch.Strict)
	}
}

func TestPauseLeavesTheStrictModeAloneWhenAsked(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Strict)

	if err := manager.Pause(time.Now().Add(time.Hour), false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode during the pause = %q, want %q", mode, killswitch.Strict)
	}
	if got := filters.events; len(got) != 1 {
		t.Errorf("filters did %v, want the one install of the mode itself", got)
	}
}

func TestTheKillSwitchIsBackBeforeTheTunnelIsRaised(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Strict)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_ = manager.resumeFromPause("the pause ended", anyPause)

	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode after the return = %q, want %q", mode, killswitch.Strict)
	}
	if got := filters.events; len(got) != 3 || got[2] != "block" {
		t.Errorf("filters did %v, want the mode installed again", got)
	}
	if !manager.PausedUntil().IsZero() {
		t.Error("the moment survived the return")
	}
}

func TestEndingAPauseByHandRaisesTheSession(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	said := captureLog(t)

	if err := manager.ResumeNow(); err == nil {
		t.Error("a start of a config nothing runs reported success")
	}

	if !manager.PausedUntil().IsZero() {
		t.Error("the moment survived the return")
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode after the return = %q, want %q", mode, killswitch.Strict)
	}
	// The session's config is one nothing runs, so the attempt is what shows.
	if !strings.Contains(said.String(), "the tunnel did not come back") {
		t.Errorf("no start was attempted: %q", said)
	}
}

func TestEndingAPauseAtOnceWaitsForTheTunnelToComeDown(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	session := &slowToStop{standing{state: StateConnected}}
	manager.active = session
	if err := manager.Pause(time.Now().Add(time.Hour), false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	said := captureLog(t)

	resumed := make(chan struct{})
	go func() {
		_ = manager.ResumeNow()
		close(resumed)
	}()
	select {
	case <-resumed:
		t.Fatal("the return went ahead while the tunnel was still coming down")
	case <-time.After(50 * time.Millisecond):
	}

	session.set(StateDisconnected)
	manager.releaseWaiters()
	select {
	case <-resumed:
	case <-time.After(resumeGrace):
		t.Fatal("the return outlived the tunnel coming down")
	}
	if !strings.Contains(said.String(), "the tunnel did not come back") ||
		strings.Contains(said.String(), "already") {
		t.Errorf("the start was not attempted on a tunnel that was down: %q", said)
	}
}

func TestCancellingAPauseLeavesTheTunnelDown(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	said := captureLog(t)

	manager.CancelPause()

	if strings.Contains(said.String(), "the tunnel did not come back") {
		t.Errorf("a cancelled pause tried to start: %q", said)
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var said bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &said
}

func TestConnectingDuringAPauseTakesTheTimerOff(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The protocol is one nothing runs, so the start stops at choosing a backend.
	_ = manager.Start(unrunnableConfig)

	if !manager.PausedUntil().IsZero() {
		t.Error("a connection left the timer armed")
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode = %q, want %q", mode, killswitch.Strict)
	}
}

func TestStoppingDuringAPauseTakesTheTimerOff(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	manager.Stop(false)

	if !manager.PausedUntil().IsZero() {
		t.Error("a stop left the timer armed")
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode = %q, want %q", mode, killswitch.Strict)
	}
}

func TestWhatIsLeftRidesTheSnapshot(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	until := time.UnixMilli(time.Now().Add(30 * time.Minute).UnixMilli())
	if err := manager.Pause(until, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	snapshot := manager.Snapshot()
	if snapshot.State != StateDisconnected {
		t.Errorf("state = %q, want %q: a pause is a disconnected tunnel",
			snapshot.State, StateDisconnected)
	}
	if left := snapshot.PauseLeft; left <= 29*time.Minute || left > 30*time.Minute {
		t.Errorf("snapshot pause left = %v, want just under 30m", left)
	}
}

// The moment a client sends is read off the wall clock. Once armed, the end
// must not move when someone sets that clock.
func TestAPauseCountsOnTheMonotonicClock(t *testing.T) {
	var timer pause
	timer.arm(time.UnixMilli(time.Now().Add(time.Hour).UnixMilli()), func(uint64) {})
	defer timer.end()

	if ends := timer.deadline(); !strings.Contains(ends.String(), " m=") {
		t.Errorf("the pause ends at %v, which has no monotonic reading", ends)
	}
	if left := timer.left(); left <= 59*time.Minute || left > time.Hour {
		t.Errorf("left = %v, want just under an hour", left)
	}
}

func TestAPauseDueButNotRaisedStillHolds(t *testing.T) {
	var timer pause
	timer.arm(time.Now().Add(-time.Second), func(uint64) {})
	defer timer.end()

	if left := timer.left(); left <= 0 {
		t.Errorf("a pause not yet raised has %v left", left)
	}
	timer.end()
	if left := timer.left(); left != 0 {
		t.Errorf("no pause has %v left", left)
	}
}

func TestAStartAStopOvertookPutsNoKillSwitchBack(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Strict)
	decided := manager.stopCount()
	manager.Stop(true)
	before := len(filters.events)

	if err := manager.start(unrunnableConfig, originRule, decided); err != nil {
		t.Fatalf("the superseded start failed: %v", err)
	}

	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode = %q, want the network the stop opened", mode)
	}
	if !manager.lifted.held() {
		t.Error("the superseded start took the lifted mode")
	}
	if got := filters.events[before:]; len(got) != 0 {
		t.Errorf("filters did %v after the stop", got)
	}
}

func TestAStopAfterThePauseEndedWins(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	said := captureLog(t)
	// The stop lands after the return was decided and before it starts.
	manager.startUnattended = func(raw []byte, origin startOrigin, token int) error {
		manager.Stop(true)
		return manager.start(raw, origin, token)
	}

	if err := manager.ResumeNow(); err != nil {
		t.Fatalf("the superseded return failed: %v", err)
	}

	if strings.Contains(said.String(), "the tunnel did not come back") {
		t.Errorf("the return started over the stop: %q", said)
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode = %q, want the network the stop opened", mode)
	}
	manager.mutex.Lock()
	asked := manager.stopAsked
	manager.mutex.Unlock()
	if !asked {
		t.Error("the return cleared the stop after it")
	}
}

// pausingOnStop is a session a pause reaches while a stop takes it down: the
// stop has said its word and the tunnel is still up.
type pausingOnStop struct {
	standing
	pause func() error
	err   error
}

func (s *pausingOnStop) Stop() {
	if pause := s.pause; pause != nil {
		s.pause = nil
		s.err = pause()
	}
	s.standing.Stop()
}

func TestAPauseCannotOutliveAStopTakingTheTunnelDown(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Strict)
	session := &pausingOnStop{standing: standing{state: StateConnected}}
	session.pause = func() error { return manager.Pause(time.Now().Add(time.Hour), true) }
	manager.active = session
	before := len(filters.events)

	manager.Stop(false)

	if !errors.Is(session.err, ErrNothingToPause) {
		t.Errorf("the pause after the stop answered %v, want %v", session.err, ErrNothingToPause)
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode = %q, want %q", mode, killswitch.Strict)
	}
	if !manager.PausedUntil().IsZero() {
		t.Error("the pause armed a return after the stop")
	}
	if got := filters.events[before:]; len(got) != 0 {
		t.Errorf("filters did %v after the stop", got)
	}
}

func TestAPauseAStopOvertookTouchesNothing(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Strict)
	decided := manager.stopCount()
	manager.Stop(false)
	// A later start has the session up again.
	session := &standing{state: StateConnected}
	manager.mutex.Lock()
	manager.active = session
	manager.stopAsked = false
	manager.mutex.Unlock()
	before := len(filters.events)

	if _, err := manager.armPause(decided, time.Now().Add(time.Hour), true); !errors.Is(err, ErrNothingToPause) {
		t.Errorf("the superseded pause answered %v, want %v", err, ErrNothingToPause)
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode = %q, want %q", mode, killswitch.Strict)
	}
	if !manager.PausedUntil().IsZero() {
		t.Error("the superseded pause armed a return")
	}
	if got := filters.events[before:]; len(got) != 0 {
		t.Errorf("filters did %v after the stop", got)
	}
}

func TestATimerThatFiredAsItsPauseEndedLeavesTheNextPause(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	if err := manager.Pause(time.Now().Add(time.Hour), false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	manager.paused.mutex.Lock()
	first := manager.paused.armed
	manager.paused.mutex.Unlock()
	if err := manager.ResumeNow(); err != nil {
		t.Fatalf("the return failed: %v", err)
	}
	within.Receive(t, raised, "the return to raise the tunnel")
	manager.mutex.Lock()
	manager.active = &standing{state: StateConnected}
	manager.mutex.Unlock()
	second := time.Now().Add(2 * time.Hour)
	if err := manager.Pause(second, false); err != nil {
		t.Fatalf("the second pause was refused: %v", err)
	}

	// The first timer fired before the hand ended its pause and runs only now.
	if err := manager.resumeFromPause("the pause ended", first); err != nil {
		t.Fatalf("the late timer failed: %v", err)
	}

	if until := manager.PausedUntil(); !until.Equal(second) {
		t.Errorf("the second pause ends at %v, want %v", until, second)
	}
	select {
	case origin := <-raised:
		t.Errorf("the late timer raised the tunnel as %v", origin)
	default:
	}
}

// resumingOnStop is a session a return from the pause reaches while the pause
// takes it down: the pause has said its word and has yet to write it down.
type resumingOnStop struct {
	standing
	resume func()
}

func (s *resumingOnStop) Stop() {
	s.standing.Stop()
	if resume := s.resume; resume != nil {
		s.resume = nil
		resume()
	}
}

func TestAReturnFromAPauseBeforeItWasWrittenDownStaysRemembered(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	manager.config = []byte(sampleConfig)
	session := &resumingOnStop{standing: standing{state: StateConnected}}
	session.resume = func() { _ = manager.ResumeNow() }
	manager.active = session
	// The return comes up as a start commits.
	manager.startUnattended = func([]byte, startOrigin, int) error {
		manager.mutex.Lock()
		manager.returnWanted = true
		manager.mutex.Unlock()
		manager.rememberSession()
		return nil
	}

	if err := manager.Pause(time.Now().Add(time.Hour), false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if raw, err := manager.lastSession.Read(); err != nil || string(raw) != sampleConfig {
		t.Errorf("the session raised again is remembered as %q, %v", raw, err)
	}
}

// managerResumingIntoAFailure has a strict session paused, the network watched
// and the first raise refused before the engine answered.
func managerResumingIntoAFailure(t *testing.T) (*Manager, chan startOrigin) {
	t.Helper()
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.startNetworkWatch()
	standIn(manager, otherNetwork)
	manager.config = []byte(sampleConfig)
	raised := failingFirst(manager, ErrStartFailed)
	if err := manager.Pause(time.Now().Add(time.Hour), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := manager.resumeFromPause("the pause ended", anyPause); err == nil {
		t.Fatal("the refused return reported success")
	}
	expectRaised(t, raised, originResume)
	return manager, raised
}

func TestAnEndOfAPauseRefusedBeforeTheEngineAnsweredIsAskedAgain(t *testing.T) {
	manager, raised := managerResumingIntoAFailure(t)
	expectAskedAgain(t, manager)

	manager.onNetworkSettled()

	expectRaised(t, raised, originResume)
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode = %q, want %q", mode, killswitch.Strict)
	}
}

func TestAnEndOfAPauseOwedAgainIsCalledOffByAStop(t *testing.T) {
	manager, raised := managerResumingIntoAFailure(t)

	manager.Stop(false)
	manager.onNetworkSettled()

	expectNothingRaised(t, raised)
}

func TestAnEndOfAPauseThatFailedLateIsAskedAgainUnlessStopped(t *testing.T) {
	for _, failure := range []error{ErrServerUnresolved, ErrHandshakeTimeout} {
		for _, stopped := range []bool{false, true} {
			manager, _ := pausedManager(t, killswitch.Off)
			manager.startNetworkWatch()
			standIn(manager, otherNetwork)
			manager.config = []byte(sampleConfig)
			session := &standing{state: StateConnected}
			manager.active = session
			manager.chooseBackend = func(string, ProxySession) (backend, error) { return session, nil }
			if err := manager.Pause(time.Now().Add(time.Hour), false); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if err := manager.ResumeNow(); err != nil {
				t.Fatalf("the return failed: %v", err)
			}
			raised := failingFirst(manager, nil)

			manager.noteFailure(session, failure)
			expectAskedAgain(t, manager)
			if stopped {
				manager.Stop(false)
			}
			manager.onNetworkSettled()

			if stopped {
				expectNothingRaised(t, raised)
			} else {
				expectRaised(t, raised, originResume)
			}
		}
	}
}
