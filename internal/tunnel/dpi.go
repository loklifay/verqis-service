package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis-service/internal/zapret"
)

// dpiRetry waits out a run that failed before the next try of the same plan
// over the same interfaces, doubling with each failure up to dpiRetryCeiling,
// so a run that cannot start does not loop. One that ran dpiSteady was fine.
const (
	dpiRetry        = 30 * time.Second
	dpiRetryCeiling = 10 * time.Minute
	dpiSteady       = 5 * time.Minute
)

type dpiRun interface {
	Stop()
	Done() <-chan struct{}
	Err() error
}

// dpiEngine keeps at most one run of zapret2 matching the live session:
// winws2 on Windows, nfqws2 on Linux.
type dpiEngine struct {
	store     *zapret.Store
	supported bool
	start     func(context.Context, zapret.Invocation) (dpiRun, error)
	physical  func(exclude uint64) (route.Physical, error)

	// syncing orders the syncs a burst of events asks for, pending folds them.
	syncing sync.Mutex

	mutex    sync.Mutex
	pending  bool
	state    DpiState
	run      dpiRun
	key      string
	retry    *time.Timer
	retryDue time.Time

	// failures count the runs of [failedKey] that failed in a row, none starts before [notBefore].
	failedKey string
	failures  int
	notBefore time.Time
	startedAt time.Time
	now       func() time.Time

	// interfaces are what the run captures on, kept when one cannot be read.
	interfaces []uint32

	// starting is the start waiting on the run, cancelled by a stop or its session ending.
	starting *dpiStart
}

// dpiStart is a start under way for [session] and the plan it was decided on,
// as [dpiIntent] keys it, from before the interfaces are read.
type dpiStart struct {
	session backend
	intent  string
	ctx     context.Context
	cancel  context.CancelFunc
}

func (s *dpiStart) givenUp() bool {
	if s.ctx.Err() == nil {
		return false
	}
	logging.Printf("dpi engine: a start given up, the session or the plan it was for gone")
	return true
}

func newDpiEngine() *dpiEngine {
	engine := &dpiEngine{
		supported: zapret.ReleaseRuns(runtime.GOARCH),
		physical:  route.PhysicalInterface,
	}
	directory, err := zapret.Directory()
	if err != nil {
		logging.Printf("dpi engine: no directory for the component: %v", err)
		engine.supported = false
		return engine
	}
	engine.store = &zapret.Store{Directory: directory, Source: zapret.Release}
	engine.start = func(ctx context.Context, invocation zapret.Invocation) (dpiRun, error) {
		return engine.store.Start(ctx, invocation)
	}
	return engine
}

// DpiStore is the component the RPC layer installs and removes, nil where it cannot run.
func (m *Manager) DpiStore() *zapret.Store {
	if !m.dpi.supported {
		return nil
	}
	return m.dpi.store
}

// DpiCarrying is whether the session's run is up or being started, which a
// search must not run beside.
func (m *Manager) DpiCarrying() bool {
	switch m.dpiState() {
	case DpiRunning, DpiStarting:
		return true
	default:
		return false
	}
}

func (m *Manager) dpiState() DpiState {
	m.dpi.mutex.Lock()
	defer m.dpi.mutex.Unlock()
	return m.dpi.state
}

// KickDpi brings the run in line with the session in the background: starting
// it waits on a driver for seconds.
func (m *Manager) KickDpi() {
	engine := m.dpi
	engine.abandonStart(m.dpiStartOutdated)
	engine.mutex.Lock()
	if engine.pending {
		engine.mutex.Unlock()
		return
	}
	engine.pending = true
	engine.mutex.Unlock()

	go func() {
		defer logging.Recover("the DPI bypass keeping up with the session")
		engine.syncing.Lock()
		defer engine.syncing.Unlock()
		engine.mutex.Lock()
		engine.pending = false
		engine.mutex.Unlock()
		m.syncDpi()
	}()
}

// syncDpiNow is [Manager.KickDpi] on the caller's goroutine, for a change that waits on it.
func (m *Manager) syncDpiNow() {
	m.dpi.syncing.Lock()
	defer m.dpi.syncing.Unlock()
	m.syncDpi()
}

// StopDpi ends the run and waits for it, for a service going down and a
// component about to be removed.
func (m *Manager) StopDpi() { _ = m.haltDpiFor(func() error { return nil }) }

// ChangeDpi runs an install or a removal with the run down and every sync held
// off, so no start uses the files being replaced. The run comes back afterwards.
func (m *Manager) ChangeDpi(change func() error) error {
	err := m.haltDpiFor(change)
	m.KickDpi()
	return err
}

// haltDpiFor ends the run, a start included, and runs [then] before any sync
// can start another.
func (m *Manager) haltDpiFor(then func() error) error {
	m.dpi.abandonStart(func(*dpiStart) bool { return true })
	m.dpi.syncing.Lock()
	defer m.dpi.syncing.Unlock()
	m.dpi.halt()
	m.dpi.forget()
	m.setDpiState(DpiOff)
	return then()
}

func (m *Manager) syncDpi() {
	engine := m.dpi
	session, plan, environment, wanted, err := m.dpiWanted()
	if err != nil {
		engine.halt()
		m.failDpiForGood(err)
		return
	}
	var state DpiState
	switch {
	case !wanted:
		state = DpiOff
	case !engine.supported:
		state = DpiUnsupported
	case engine.store.Holding() == zapret.HoldingAbsent:
		state = DpiAbsent
	case engine.store.Holding() == zapret.HoldingBlocked:
		state = DpiBlocked
	}
	if !wanted || state != DpiOff {
		engine.halt()
		engine.forget()
		m.setDpiState(state)
		return
	}

	start := engine.beginStart(session, dpiIntent(plan, environment))
	defer engine.endStart()
	// A session that went before the start was there to cancel.
	if m.dpiStartOutdated(start) {
		start.cancel()
	}
	if start.givenUp() {
		return
	}
	physical, err := engine.physical(session.adapterLUID())
	if start.givenUp() {
		return
	}
	if err != nil {
		if engine.holdsOver(plan, environment) {
			logging.Printf("dpi engine: the interface under the tunnel could not be read, %s stays on the last one: %v", zapret.Program, err)
		} else {
			// A start with no interface to capture on would fail as the component.
			engine.halt()
			logging.Printf("dpi engine: the interface under the tunnel could not be read, %s waits for it: %v", zapret.Program, err)
			m.setDpiState(DpiFailed)
		}
		engine.retryLater(m.KickDpi)
		return
	}
	environment.Interfaces = zapret.CaptureInterfaces(physical.Interfaces())
	key := dpiKey(plan, environment)
	if engine.holds(key) || engine.waiting(key, m.KickDpi) {
		return
	}
	engine.halt()
	m.setDpiState(DpiStarting)
	invocation, err := zapret.Build(plan, environment, rand.Reader, zapret.HostTarget)
	if err == nil {
		run, startErr := engine.start(start.ctx, invocation)
		if start.givenUp() {
			if run != nil {
				run.Stop()
			}
			return
		}
		if err = startErr; err == nil {
			engine.adopt(run, key, environment.Interfaces)
			m.setDpiState(DpiRunning)
			logging.Printf("dpi engine: %s captures for %d profiles", zapret.Program, len(plan.Flows)+len(plan.Profiles)+len(plan.Content))
			go m.watchDpi(run)
			return
		}
	}
	if errors.Is(err, zapret.ErrBlocked) {
		logging.Printf("dpi engine: the component is blocked: %v", err)
		m.setDpiState(DpiBlocked)
		return
	}
	if errors.Is(err, zapret.ErrInvalidPlan) || errors.Is(err, zapret.ErrOptionsTooLong) {
		m.failDpiForGood(err)
		return
	}
	if errors.Is(err, zapret.ErrRunBusy) {
		logging.Printf("dpi engine: a search holds %s; the session's waits for it", zapret.Program)
		engine.retryLater(m.KickDpi)
		return
	}
	logging.Unexpected(logging.DpiEngineUnstartable, "dpi engine: %s did not start: %v", zapret.Program, err)
	m.setDpiState(DpiFailed)
	engine.failed(key, m.KickDpi)
}

// failDpiForGood is a plan no retry can start, only the next config changes it.
func (m *Manager) failDpiForGood(err error) {
	if m.dpiState() != DpiFailed {
		logging.Unexpected(logging.DpiEngineUnstartable, "dpi engine: the plan cannot run: %v", err)
	}
	m.setDpiState(DpiFailed)
}

func (m *Manager) watchDpi(run dpiRun) {
	defer logging.Recover("watching " + zapret.Program)
	<-run.Done()
	if !m.dpi.ended(run, m.KickDpi) {
		return
	}
	logging.Unexpected(logging.DpiEngineUnstartable, "dpi engine: %s ended by itself: %v", zapret.Program, run.Err())
	m.emitState()
}

// dpiWanted is the plan of a session that is up, never capturing the server's
// own address. A plan that does not read is an error, not no plan. Nothing is
// wanted once the service is going away.
func (m *Manager) dpiWanted() (backend, zapret.Plan, zapret.Environment, bool, error) {
	m.mutex.Lock()
	active, raw, closed := m.active, m.config, m.closed
	m.mutex.Unlock()
	if closed || active == nil || !sessionUp(active) {
		return nil, zapret.Plan{}, zapret.Environment{}, false, nil
	}
	plan, present, err := zapret.PlanFrom(raw)
	if err != nil || !present {
		return nil, zapret.Plan{}, zapret.Environment{}, false, err
	}

	var environment zapret.Environment
	// An XRay balancer may dial any of its servers, and each handshake is its own.
	if balanced, ok := active.(interface{ serverEndpoints() []netip.Addr }); ok {
		environment.Exclude = balanced.serverEndpoints()
	} else if endpoint := active.serverEndpoint(); endpoint.IsValid() {
		environment.Exclude = []netip.Addr{endpoint}
	}
	return active, plan, environment, true, nil
}

// dpiStartOutdated answers whether the session or the plan [starting] is for is gone.
func (m *Manager) dpiStartOutdated(starting *dpiStart) bool {
	return !m.dpiSessionUp(starting.session) || m.dpiWantedIntent() != starting.intent
}

// dpiWantedIntent is the [dpiIntent] of what the session wants now, empty for
// nothing.
func (m *Manager) dpiWantedIntent() string {
	_, plan, environment, wanted, err := m.dpiWanted()
	if err != nil || !wanted {
		return ""
	}
	return dpiIntent(plan, environment)
}

func (m *Manager) dpiSessionUp(session backend) bool {
	m.mutex.Lock()
	active := m.active
	m.mutex.Unlock()
	return active == session && sessionUp(session)
}

func sessionUp(session backend) bool {
	switch session.Snapshot().State {
	case StateConnected, StateReconnecting:
		return true
	default:
		return false
	}
}

func (m *Manager) setDpiState(state DpiState) {
	m.dpi.mutex.Lock()
	changed := m.dpi.state != state
	m.dpi.state = state
	m.dpi.mutex.Unlock()
	if changed {
		m.emitState()
	}
}

func dpiKey(plan zapret.Plan, environment zapret.Environment) string {
	encoded, _ := json.Marshal(plan)
	return fmt.Sprintf("%s|%v|%v", encoded, environment.Interfaces, environment.Exclude)
}

// dpiIntent is [dpiKey] without the interfaces, which only a start reads.
func dpiIntent(plan zapret.Plan, environment zapret.Environment) string {
	environment.Interfaces = nil
	return dpiKey(plan, environment)
}

func (e *dpiEngine) holds(key string) bool {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	return e.run != nil && e.key == key
}

// holdsOver answers whether the run carries this plan over the interfaces it
// already captures on.
func (e *dpiEngine) holdsOver(plan zapret.Plan, environment zapret.Environment) bool {
	e.mutex.Lock()
	interfaces := e.interfaces
	e.mutex.Unlock()
	environment.Interfaces = interfaces
	return interfaces != nil && e.holds(dpiKey(plan, environment))
}

func (e *dpiEngine) adopt(run dpiRun, key string, interfaces []uint32) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.run, e.key, e.interfaces = run, key, interfaces
	e.startedAt = e.clock()
}

// waiting answers whether [key] failed last and its wait is not over, and sees
// a timer try it then: a halt or a read of the interface since the failure may
// have taken the failure's timer.
func (e *dpiEngine) waiting(key string, kick func()) bool {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if e.run != nil || e.failedKey != key || !e.clock().Before(e.notBefore) {
		return false
	}
	if e.retry == nil || e.retryDue.Before(e.notBefore) {
		e.retryAtLocked(e.notBefore, kick)
	}
	return true
}

func (e *dpiEngine) failed(key string, kick func()) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.failedLocked(key, kick)
}

func (e *dpiEngine) failedLocked(key string, kick func()) {
	if key != e.failedKey {
		e.failedKey, e.failures = key, 0
	}
	wait := dpiRetry << min(e.failures, 10)
	wait = min(wait, dpiRetryCeiling)
	e.failures++
	e.notBefore = e.clock().Add(wait)
	e.retryAtLocked(e.notBefore, kick)
}

// forget lets the next start go at once: a new session, or another component.
func (e *dpiEngine) forget() {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.failedKey, e.failures, e.notBefore = "", 0, time.Time{}
}

func (e *dpiEngine) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

// ended fails a run that ended by itself and sets it to be tried again, in the
// step that finds it current: a sync between the two would have its own run
// reported failed. A halted run is not current.
func (e *dpiEngine) ended(run dpiRun, kick func()) bool {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if e.run != run {
		return false
	}
	key := e.key
	if e.clock().Sub(e.startedAt) >= dpiSteady {
		e.failures = 0
	}
	e.run, e.key, e.interfaces = nil, "", nil
	e.state = DpiFailed
	e.failedLocked(key, kick)
	return true
}

func (e *dpiEngine) halt() {
	e.mutex.Lock()
	run := e.run
	e.run, e.key, e.interfaces = nil, "", nil
	if e.retry != nil {
		e.retry.Stop()
		e.retry, e.retryDue = nil, time.Time{}
	}
	e.mutex.Unlock()
	if run != nil {
		run.Stop()
	}
}

func (e *dpiEngine) beginStart(session backend, intent string) *dpiStart {
	ctx, cancel := context.WithCancel(context.Background())
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.starting = &dpiStart{session: session, intent: intent, ctx: ctx, cancel: cancel}
	return e.starting
}

func (e *dpiEngine) endStart() {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if e.starting != nil {
		e.starting.cancel()
		e.starting = nil
	}
}

func (e *dpiEngine) abandonStart(gone func(*dpiStart) bool) {
	e.mutex.Lock()
	starting := e.starting
	e.mutex.Unlock()
	if starting != nil && gone(starting) {
		starting.cancel()
	}
}

func (e *dpiEngine) retryLater(kick func()) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.retryAtLocked(e.clock().Add(dpiRetry), kick)
}

func (e *dpiEngine) retryAtLocked(due time.Time, kick func()) {
	if e.retry != nil {
		e.retry.Stop()
	}
	e.retry, e.retryDue = time.AfterFunc(due.Sub(e.clock()), kick), due
}
