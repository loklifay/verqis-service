package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"verqis-service/internal/route"
	"verqis-service/internal/within"
	"verqis-service/internal/zapret"
)

type fakeDpiRun struct {
	stopped  bool
	done     chan struct{}
	stopping sync.Once
}

func newFakeDpiRun() *fakeDpiRun { return &fakeDpiRun{done: make(chan struct{})} }

func (r *fakeDpiRun) Stop() {
	r.stopping.Do(func() {
		r.stopped = true
		close(r.done)
	})
}

// die ends the run the way a crash would, without anyone stopping it.
func (r *fakeDpiRun) die() { r.stopping.Do(func() { close(r.done) }) }

func (r *fakeDpiRun) Done() <-chan struct{} { return r.done }
func (r *fakeDpiRun) Err() error            { return errors.New("exited: windivert: error 5") }

// watches answers whether [invocation] captures on [interfaces] and leaves the
// session's server alone.
func watches(invocation zapret.Invocation, interfaces ...uint32) bool {
	server := []netip.Addr{netip.MustParseAddr("203.0.113.5")}
	return slices.Equal(invocation.Capture.Interfaces, interfaces) && slices.Equal(invocation.Capture.Exclude, server)
}

type endpointBackend struct {
	*standingBackend
	endpoint netip.Addr
}

func (b *endpointBackend) serverEndpoint() netip.Addr { return b.endpoint }

type dpiBench struct {
	manager     *Manager
	tunnel      *endpointBackend
	invocations []zapret.Invocation
	runs        []*fakeDpiRun
	refusal     error
	interfaces  route.Physical
	unread      error

	// waiting, when set, is a run that never reports a capture.
	waiting chan struct{}

	mutex  sync.Mutex
	states []DpiState
}

func (b *dpiBench) told(state DpiState) bool {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return slices.Contains(b.states, state)
}

const planned = `{"protocol":"awg","dpiEngine":{"profiles":[{"names":["youtube.com"],` +
	`"strategy":{"tls":{"split":["midsld"]}}}]}}`

// installedComponent stands the files of a release where the store looks, so
// the manager reads it as installed.
func installedComponent(t *testing.T) *zapret.Store {
	t.Helper()
	store := &zapret.Store{
		Directory: filepath.Join(t.TempDir(), "zapret2"),
		Source:    zapret.Source{Version: "test", Files: []zapret.File{{Path: zapret.Executable}}},
	}
	if err := os.MkdirAll(store.VersionDirectory(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.VersionDirectory(), zapret.Executable), []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	return store
}

func newDpiBench(t *testing.T, config string) *dpiBench {
	t.Helper()
	manager, standing := managerUnderTunnel(t, trustedNetwork)
	bench := &dpiBench{
		manager: manager,
		tunnel: &endpointBackend{
			standingBackend: standing,
			endpoint:        netip.MustParseAddr("203.0.113.5"),
		},
		interfaces: route.Physical{V4: route.Gateway{LUID: 1, Index: 7}},
	}
	manager.active = bench.tunnel
	manager.config = []byte(config)
	manager.dpi = &dpiEngine{
		supported: true,
		store:     installedComponent(t),
		physical:  func(uint64) (route.Physical, error) { return bench.interfaces, bench.unread },
		start: func(ctx context.Context, invocation zapret.Invocation) (dpiRun, error) {
			if bench.waiting != nil {
				bench.waiting <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if bench.refusal != nil {
				return nil, bench.refusal
			}
			bench.invocations = append(bench.invocations, invocation)
			run := newFakeDpiRun()
			bench.runs = append(bench.runs, run)
			return run, nil
		},
	}
	manager.OnChange = func() {
		snapshot := manager.Snapshot()
		bench.mutex.Lock()
		bench.states = append(bench.states, snapshot.DpiEngine)
		bench.mutex.Unlock()
	}
	t.Cleanup(manager.StopDpi)
	return bench
}

func TestTheBypassRunsBesideASessionThatAsksForIt(t *testing.T) {
	bench := newDpiBench(t, planned)

	bench.manager.syncDpi()

	if len(bench.invocations) != 1 {
		t.Fatalf("%d runs started", len(bench.invocations))
	}
	if !watches(bench.invocations[0], 7) {
		t.Errorf("the run captures %+v", bench.invocations[0].Capture)
	}
	if got := bench.manager.Snapshot().DpiEngine; got != DpiRunning {
		t.Errorf("the state reads %q", got)
	}
	if !bench.told(DpiRunning) {
		t.Error("the client was not told the bypass runs")
	}
}

func TestTheSameSessionIsNotRestartedForEveryEvent(t *testing.T) {
	bench := newDpiBench(t, planned)

	bench.manager.syncDpi()
	bench.manager.syncDpi()

	if len(bench.invocations) != 1 {
		t.Errorf("%d runs started for one session", len(bench.invocations))
	}
}

func TestANewInterfaceUnderTheTunnelMovesTheBypass(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.manager.syncDpi()

	bench.interfaces = route.Physical{V4: route.Gateway{LUID: 2, Index: 12}}
	bench.manager.syncDpi()

	if len(bench.invocations) != 2 || !bench.runs[0].stopped {
		t.Fatalf("%d runs, the first stopped: %v", len(bench.invocations), bench.runs[0].stopped)
	}
	if !watches(bench.invocations[1], 12) {
		t.Errorf("the second run captures %+v", bench.invocations[1].Capture)
	}
}

func TestTheSameAdaptersInAnotherShapeKeepTheBypass(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.manager.syncDpi()

	for _, shape := range []route.Physical{
		{V4: route.Gateway{LUID: 1, Index: 7}, V6: route.Gateway{LUID: 1, Index: 7}},
		{V6: route.Gateway{LUID: 1, Index: 7}},
	} {
		bench.interfaces = shape
		bench.manager.syncDpi()
	}
	if len(bench.invocations) != 1 {
		t.Errorf("%d runs for one adapter under both families", len(bench.invocations))
	}

	bench.interfaces = route.Physical{V4: route.Gateway{LUID: 1, Index: 7}, V6: route.Gateway{LUID: 2, Index: 9}}
	bench.manager.syncDpi()
	bench.interfaces = route.Physical{V4: route.Gateway{LUID: 2, Index: 9}, V6: route.Gateway{LUID: 1, Index: 7}}
	bench.manager.syncDpi()
	if len(bench.invocations) != 2 || !watches(bench.invocations[1], 7, 9) {
		t.Errorf("%d runs once a second adapter came and the families swapped", len(bench.invocations))
	}
}

func TestARouteToTheInternetOverAnotherAdapterIsCapturedThereToo(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.manager.syncDpi()

	held := bench.interfaces
	held.Routes = []route.ForeignRoute{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Index: 12}}
	bench.interfaces = held
	bench.manager.syncDpi()

	if len(bench.invocations) != 2 || !bench.runs[0].stopped {
		t.Fatalf("%d runs, the first stopped: %v", len(bench.invocations), bench.runs[0].stopped)
	}
	if !watches(bench.invocations[1], 7, 12) {
		t.Errorf("the second run captures %+v", bench.invocations[1].Capture)
	}

	held.Routes = nil
	bench.interfaces = held
	bench.manager.syncDpi()
	if len(bench.invocations) != 3 || !watches(bench.invocations[2], 7) {
		t.Errorf("%d runs once the route went", len(bench.invocations))
	}
}

func TestANewSetReachesTheSessionThatIsUp(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.manager.syncDpi()

	answer, err := bench.manager.Reconfigure([]byte(`{"protocol":"awg","dpiEngine":{"profiles":[{"names":["youtube.com"],` +
		`"strategy":{"tls":{"split":["host"]}}}]}}`))
	if err != nil || !answer.Applied {
		t.Fatalf("the session answered %+v, %v", answer, err)
	}
	bench.manager.syncDpiNow()

	if len(bench.invocations) != 2 || !bench.runs[0].stopped {
		t.Fatalf("%d runs, the first stopped: %v", len(bench.invocations), bench.runs[0].stopped)
	}

	answer, err = bench.manager.Reconfigure([]byte(`{"protocol":"awg"}`))
	if err != nil || !answer.Applied {
		t.Fatalf("without a set the session answered %+v, %v", answer, err)
	}
	bench.manager.syncDpiNow()

	if len(bench.invocations) != 2 || !bench.runs[1].stopped {
		t.Errorf("%d runs, the second stopped: %v", len(bench.invocations), bench.runs[1].stopped)
	}
}

func TestAnInterfaceThatCouldNotBeReadLeavesTheBypassRunning(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.manager.syncDpi()

	bench.unread = errors.New("GetBestRoute2: the parameter is incorrect")
	bench.manager.syncDpi()

	if len(bench.invocations) != 1 || bench.runs[0].stopped {
		t.Fatalf("%d runs, the first stopped: %v", len(bench.invocations), bench.runs[0].stopped)
	}
	if got := bench.manager.dpiState(); got != DpiRunning {
		t.Errorf("the state reads %q", got)
	}
	bench.manager.dpi.mutex.Lock()
	retrying := bench.manager.dpi.retry != nil
	bench.manager.dpi.mutex.Unlock()
	if !retrying {
		t.Error("nothing reads the interface again")
	}

	bench.unread = nil
	bench.manager.syncDpi()
	if len(bench.invocations) != 1 {
		t.Errorf("%d runs once the same interface reads again", len(bench.invocations))
	}
}

func TestAnInterfaceThatCouldNotBeReadStartsNothingUntilItReads(t *testing.T) {
	for _, from := range []string{"the first start", "a new plan"} {
		t.Run(from, func(t *testing.T) {
			bench := newDpiBench(t, planned)
			if from == "a new plan" {
				bench.manager.syncDpi()
				bench.manager.config = []byte(`{"protocol":"awg","dpiEngine":{"profiles":[{"names":["example.org"],` +
					`"strategy":{"tls":{"split":["midsld"]}}}]}}`)
			}
			began := len(bench.invocations)
			bench.mutex.Lock()
			bench.states = nil
			bench.mutex.Unlock()

			bench.unread = errors.New("GetBestRoute2: the parameter is incorrect")
			bench.manager.syncDpi()

			if len(bench.invocations) != began || bench.told(DpiStarting) {
				t.Fatalf("over no interface %d runs started, a start told: %v", len(bench.invocations)-began, bench.told(DpiStarting))
			}
			if began > 0 && !bench.runs[0].stopped {
				t.Error("the run of the old plan stayed up")
			}
			if got := bench.manager.dpiState(); got != DpiFailed {
				t.Errorf("the state reads %q", got)
			}
			bench.manager.dpi.mutex.Lock()
			retrying := bench.manager.dpi.retry != nil
			bench.manager.dpi.mutex.Unlock()
			if !retrying {
				t.Error("nothing reads the interface again")
			}

			bench.unread = nil
			bench.manager.syncDpi()
			bench.manager.syncDpi()
			if len(bench.invocations) != began+1 || !watches(bench.invocations[began], 7) {
				t.Errorf("%d runs once the interface reads", len(bench.invocations)-began)
			}
		})
	}
}

func TestTheBypassGoesWithTheSession(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.manager.syncDpi()

	bench.tunnel.Stop()
	bench.manager.syncDpi()

	if !bench.runs[0].stopped {
		t.Error("the run outlived the session")
	}
	if got := bench.manager.dpiState(); got != DpiOff {
		t.Errorf("the state reads %q", got)
	}
}

func TestASessionWithoutThePlanRunsNothing(t *testing.T) {
	bench := newDpiBench(t, `{"protocol":"awg"}`)

	bench.manager.syncDpi()

	if len(bench.invocations) != 0 || bench.manager.dpiState() != DpiOff {
		t.Errorf("%d runs, state %q", len(bench.invocations), bench.manager.dpiState())
	}
}

func TestAMissingComponentIsSaidRatherThanStarted(t *testing.T) {
	bench := newDpiBench(t, planned)
	if err := bench.manager.dpi.store.Remove(); err != nil {
		t.Fatal(err)
	}

	bench.manager.syncDpi()

	if len(bench.invocations) != 0 || bench.manager.dpiState() != DpiAbsent {
		t.Errorf("%d runs, state %q", len(bench.invocations), bench.manager.dpiState())
	}
}

func TestAMachineTheReleaseCannotRunOnIsToldSo(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.manager.dpi.supported = false

	bench.manager.syncDpi()

	if bench.manager.dpiState() != DpiUnsupported {
		t.Errorf("the state reads %q", bench.manager.dpiState())
	}
}

func TestAnAntivirusRefusalIsNamedAndNotRetried(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.refusal = errors.Join(zapret.ErrBlocked, errors.New("virus"))

	bench.manager.syncDpi()

	if bench.manager.dpiState() != DpiBlocked {
		t.Errorf("the state reads %q", bench.manager.dpiState())
	}
	if bench.manager.dpi.retry != nil {
		t.Error("a blocked component is tried again on a timer")
	}
}

// died ends the first run as a crash would and waits for the client to hear it.
// The engine's clock is then [now].
func died(t *testing.T, bench *dpiBench, now *time.Time) {
	t.Helper()
	bench.manager.dpi.now = func() time.Time { return *now }
	bench.manager.syncDpi()
	bench.runs[0].die()
	deadline := time.Now().Add(5 * time.Second)
	for !bench.told(DpiFailed) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !bench.told(DpiFailed) {
		t.Fatalf("the client was not told the run ended, state %q", bench.manager.dpiState())
	}
}

func TestABypassThatDiesIsReportedAndTriedAgainAfterItsWait(t *testing.T) {
	bench := newDpiBench(t, planned)
	now := time.Now()
	died(t, bench, &now)
	bench.manager.dpi.mutex.Lock()
	retrying := bench.manager.dpi.retry != nil
	bench.manager.dpi.mutex.Unlock()
	if !retrying {
		t.Error("nothing tries the run again")
	}

	for range 3 {
		bench.manager.syncDpi()
	}
	if len(bench.invocations) != 1 {
		t.Errorf("%d runs from network events within the wait", len(bench.invocations))
	}

	now = now.Add(dpiRetry)
	bench.manager.syncDpi()
	if len(bench.invocations) != 2 {
		t.Errorf("%d runs once the wait was over", len(bench.invocations))
	}
}

func TestEachFailureInARowWaitsLonger(t *testing.T) {
	bench := newDpiBench(t, planned)
	now := time.Now()
	died(t, bench, &now)

	now = now.Add(dpiRetry)
	bench.manager.syncDpi()
	bench.runs[1].die()
	deadline := time.Now().Add(5 * time.Second)
	for {
		bench.manager.dpi.mutex.Lock()
		failures := bench.manager.dpi.failures
		bench.manager.dpi.mutex.Unlock()
		if failures == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second run's end was never heard")
		}
		time.Sleep(10 * time.Millisecond)
	}

	now = now.Add(dpiRetry)
	bench.manager.syncDpi()
	if len(bench.invocations) != 2 {
		t.Errorf("%d runs within the second, longer wait", len(bench.invocations))
	}
	now = now.Add(dpiRetry)
	bench.manager.syncDpi()
	if len(bench.invocations) != 3 {
		t.Errorf("%d runs once the second wait was over", len(bench.invocations))
	}
}

func TestAnInterfaceThatCouldNotBeReadInAWaitLeavesATimerForItsEnd(t *testing.T) {
	bench := newDpiBench(t, planned)
	now := time.Now()
	bench.manager.dpi.now = func() time.Time { return now }
	bench.refusal = errors.New("the driver did not load")
	bench.manager.syncDpi()
	now = now.Add(dpiRetry)
	bench.manager.syncDpi()
	bench.manager.dpi.mutex.Lock()
	due := bench.manager.dpi.notBefore
	bench.manager.dpi.mutex.Unlock()

	bench.unread = errors.New("GetBestRoute2: the parameter is incorrect")
	bench.manager.syncDpi()
	bench.unread = nil
	now = now.Add(dpiRetry)
	bench.manager.syncDpi()

	bench.manager.dpi.mutex.Lock()
	armed, at := bench.manager.dpi.retry != nil, bench.manager.dpi.retryDue
	bench.manager.dpi.mutex.Unlock()
	if !armed || !at.Equal(due) {
		t.Errorf("the timer is armed %v for %v, want for the end of the wait %v", armed, at, due)
	}
}

func TestAWaitIsNotOwedByAnotherInterfaceOrAnotherComponent(t *testing.T) {
	for _, change := range []string{"another interface", "another component"} {
		t.Run(change, func(t *testing.T) {
			bench := newDpiBench(t, planned)
			now := time.Now()
			died(t, bench, &now)

			if change == "another interface" {
				bench.interfaces = route.Physical{V4: route.Gateway{LUID: 2, Index: 12}}
			} else {
				_ = bench.manager.haltDpiFor(func() error { return nil })
			}
			bench.manager.syncDpi()

			if len(bench.invocations) != 2 {
				t.Errorf("%d runs after %s", len(bench.invocations), change)
			}
		})
	}
}

func TestAWaitEndsWithTheSession(t *testing.T) {
	bench := newDpiBench(t, planned)
	now := time.Now()
	died(t, bench, &now)

	bench.tunnel.Stop()
	bench.manager.syncDpi()

	bench.manager.dpi.mutex.Lock()
	retrying := bench.manager.dpi.retry != nil
	bench.manager.dpi.mutex.Unlock()
	if retrying {
		t.Error("a run is still tried for a session that went")
	}
}

func TestASessionWithAnUnreadablePlanIsRefused(t *testing.T) {
	manager, _ := managerWithOwnStores(t)

	err := manager.Start([]byte(`{"protocol":"awg","dpiEngine":{"profiles":[{"names":["a b"]}]}}`))

	if !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("the session answered %v", err)
	}
}

func TestAPlanThatCanNeverStartIsFailedWithoutATimer(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.refusal = zapret.ErrOptionsTooLong

	bench.manager.syncDpi()

	if bench.manager.dpiState() != DpiFailed {
		t.Errorf("the state reads %q", bench.manager.dpiState())
	}
	if bench.manager.dpi.retry != nil {
		t.Error("a plan that cannot fit is tried again on a timer")
	}
}

func TestAPlanThatDoesNotReadIsFailedRatherThanOff(t *testing.T) {
	bench := newDpiBench(t, `{"protocol":"awg","dpiEngine":{"profiles":[{"names":["a b"]}]}}`)

	bench.manager.syncDpi()

	if len(bench.invocations) != 0 || bench.manager.dpiState() != DpiFailed {
		t.Errorf("%d runs, state %q", len(bench.invocations), bench.manager.dpiState())
	}
	if bench.manager.dpi.retry != nil {
		t.Error("a plan that does not read is tried again on a timer")
	}
}

// startStuck begins a sync whose run never reports a capture and answers
// when the sync has returned.
func (b *dpiBench) startStuck(t *testing.T) <-chan struct{} {
	t.Helper()
	b.waiting = make(chan struct{})
	synced := make(chan struct{})
	go func() {
		b.manager.dpi.syncing.Lock()
		defer b.manager.dpi.syncing.Unlock()
		b.manager.syncDpi()
		close(synced)
	}()
	select {
	case <-b.waiting:
	case <-time.After(time.Second):
		t.Fatal("the run was never started")
	}
	return synced
}

func TestAStopDoesNotWaitOutAStartingBypass(t *testing.T) {
	bench := newDpiBench(t, planned)
	synced := bench.startStuck(t)

	stopped := make(chan struct{})
	go func() {
		bench.manager.StopDpi()
		close(stopped)
	}()

	within.Receive(t, stopped, "the stop to return without the start")
	within.Receive(t, synced, "the start to end")
	if bench.told(DpiRunning) || bench.manager.dpiState() != DpiOff {
		t.Errorf("the state reads %q", bench.manager.dpiState())
	}
	if bench.manager.dpi.retry != nil {
		t.Error("a start given up was set to be tried again")
	}
}

func TestAStartIsGivenUpWhenItsSessionGoes(t *testing.T) {
	bench := newDpiBench(t, planned)
	synced := bench.startStuck(t)

	bench.tunnel.Stop()
	bench.manager.KickDpi()

	within.Receive(t, synced, "the start to end with its session")
	if bench.told(DpiRunning) {
		t.Error("a start given up was said to run")
	}
}

// syncReading begins a sync held in its read of the interfaces, let go by
// [release], and answers when the sync has returned.
func (b *dpiBench) syncReading(t *testing.T) (synced <-chan struct{}, release func()) {
	t.Helper()
	reading, read, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	b.manager.dpi.physical = func(uint64) (route.Physical, error) {
		reading <- struct{}{}
		<-read
		return b.interfaces, b.unread
	}
	go func() {
		b.manager.syncDpiNow()
		close(done)
	}()
	within.Receive(t, reading, "the sync to read the interfaces")
	return done, func() { close(read) }
}

func TestAStartDecidedBeforeTheInterfacesWereReadIsGivenUpWithItsSession(t *testing.T) {
	for _, change := range []struct {
		name string
		make func(*dpiBench)
	}{
		{"session gone", func(bench *dpiBench) {
			bench.tunnel.Stop()
			bench.manager.KickDpi()
		}},
		{"service stopping", func(bench *dpiBench) {
			stopping := make(chan struct{})
			go func() {
				bench.manager.StopDpi()
				close(stopping)
			}()
			bench.manager.dpi.mutex.Lock()
			start := bench.manager.dpi.starting
			bench.manager.dpi.mutex.Unlock()
			<-start.ctx.Done()
			t.Cleanup(func() { <-stopping })
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			bench := newDpiBench(t, planned)
			synced, release := bench.syncReading(t)

			change.make(bench)
			release()
			within.Receive(t, synced, "the sync to return")
			bench.manager.StopDpi()

			if len(bench.invocations) != 0 || bench.told(DpiStarting) {
				t.Errorf("%d runs started for a plan already gone", len(bench.invocations))
			}
		})
	}
}

// The run came up before the stop was heard, so it is closed unannounced.
func TestARunThatCameUpForASessionAlreadyGoneIsClosed(t *testing.T) {
	bench := newDpiBench(t, planned)
	start := bench.manager.dpi.start
	bench.manager.dpi.start = func(ctx context.Context, invocation zapret.Invocation) (dpiRun, error) {
		run, err := start(ctx, invocation)
		bench.tunnel.Stop()
		bench.manager.KickDpi()
		return run, err
	}

	bench.manager.syncDpiNow()

	if len(bench.runs) != 1 || !bench.runs[0].stopped || bench.told(DpiRunning) {
		t.Errorf("%d runs, told running: %v", len(bench.runs), bench.told(DpiRunning))
	}
}

func TestAnEventOfTheSameSessionLetsTheStartFinish(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.startStuck(t)

	bench.manager.KickDpi()

	bench.manager.dpi.mutex.Lock()
	starting := bench.manager.dpi.starting
	bench.manager.dpi.mutex.Unlock()
	if starting == nil {
		t.Fatal("no start was under way")
	}
	if starting.ctx.Err() != nil {
		t.Error("the start was given up while its session stood")
	}
	bench.tunnel.Stop()
}

// A server changed under the same engine moves what the run must leave alone,
// so the start decided before it would capture the new server's own traffic.
func TestAStartIsGivenUpWhenThePlanOfItsSessionMoves(t *testing.T) {
	bench := newDpiBench(t, planned)
	synced := bench.startStuck(t)

	bench.tunnel.endpoint = netip.MustParseAddr("203.0.113.6")
	bench.manager.KickDpi()

	select {
	case <-synced:
	case <-time.After(time.Second):
		t.Fatal("the start outlived the plan it was decided on")
	}
	if bench.told(DpiRunning) {
		t.Error("a start given up was said to run")
	}
	select {
	case <-bench.waiting:
	case <-time.After(time.Second):
		t.Fatal("the plan as it stands now was not started")
	}
}

// An install that ends as the service goes away kicks the run, and the session
// is still up until the stop comes after it.
func TestNothingStartsTheBypassOnceTheServiceIsGoingAway(t *testing.T) {
	bench := newDpiBench(t, planned)
	bench.manager.Close()

	bench.manager.syncDpi()

	if len(bench.invocations) != 0 || bench.manager.dpiState() != DpiOff {
		t.Errorf("%d runs, state %q", len(bench.invocations), bench.manager.dpiState())
	}
}
