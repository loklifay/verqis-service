package tunnel

import (
	"bytes"
	"errors"
	"slices"
	"sync"
	"time"

	"verqis-service/internal/logging"
	"verqis-service/internal/netid"
)

// networkSettleDelay lets the burst of notifications after a wake or a dock settle
// before the tables are read. networkSettleLimit bounds a burst that never settles.
const (
	networkSettleDelay = 2 * time.Second
	networkSettleLimit = 10 * time.Second
)

// networkWatch calls back once addresses or routes stop moving.
type networkWatch struct {
	// unsubscribe ends the platform's notifications, nil while there are none.
	unsubscribe func()

	mutex   sync.Mutex
	timer   *time.Timer
	later   *time.Timer
	stopped bool
	clock   wallClock
	ticker  *time.Ticker
	done    chan struct{}
	timing  watchTiming

	// burst is when the notifications [timer] waits out began. settles numbers the timers.
	burst   time.Time
	settles uint64

	// laterDue is when [later] fires. laters numbers it, so only the one that fired lets go.
	laterDue time.Time
	laters   uint64

	// Without notifications the subscription is asked for again, ever later, calling [unheard].
	subscribe     subscription
	onSettled     func()
	unheard       func()
	resubscribe   *time.Timer
	resubscribeIn time.Duration
}

type watchTiming struct {
	firstResubscribe time.Duration
	settle           time.Duration
	settleLimit      time.Duration
}

var networkTiming = watchTiming{
	firstResubscribe: firstResubscribe,
	settle:           networkSettleDelay,
	settleLimit:      networkSettleLimit,
}

// subscription hears the network through [notify] until the returned function
// ends it. [lost] is called once if the platform ends it first.
type subscription func(notify, lost func()) (func(), error)

// The first attempt again comes soon, as the failure may be the boot's. Later
// ones settle at a minute.
const (
	firstResubscribe = 2 * time.Second
	lastResubscribe  = time.Minute
)

// watchNetwork never fails. A subscription refused or lost is asked for again
// while the clock and [unheard] stand in for it.
func watchNetwork(onSettled, unheard func(), onClockJump func(time.Duration)) *networkWatch {
	return watchNetworkBy(subscribeToNetwork, networkTiming, onSettled, unheard, onClockJump)
}

func watchNetworkBy(
	subscribe subscription, timing watchTiming, onSettled, unheard func(), onClockJump func(time.Duration),
) *networkWatch {
	watch := &networkWatch{subscribe: subscribe, timing: timing, onSettled: onSettled, unheard: unheard}
	watch.listen()
	watch.watchClock(onClockJump)
	return watch
}

// listen subscribes, or arranges to try again.
func (w *networkWatch) listen() {
	unsubscribe, err := w.subscribe(func() { w.schedule(w.onSettled) }, w.lost)

	w.mutex.Lock()
	if w.stopped {
		w.mutex.Unlock()
		// Outside the mutex: cancelling waits for a callback that waits for the mutex.
		if err == nil {
			unsubscribe()
		}
		return
	}
	if err != nil {
		if w.resubscribeIn == 0 {
			logging.Unexpected(logging.NetworkUnwatched,
				"the network under the tunnel is not being watched: %v", err)
		}
		w.resubscribeLocked()
		w.mutex.Unlock()
		return
	}
	again := w.resubscribeIn > 0
	w.unsubscribe = unsubscribe
	w.resubscribeIn = 0
	w.mutex.Unlock()
	if again {
		logging.Printf("the network under the tunnel is watched again")
		// Neither platform replays the tables to a new subscription.
		w.schedule(w.onSettled)
	}
}

// lost is the platform ending the notifications by itself.
func (w *networkWatch) lost() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.stopped {
		return
	}
	logging.Unexpected(logging.NetworkUnwatched, "the network under the tunnel stopped being heard")
	w.unsubscribe = nil
	w.resubscribeLocked()
}

// Called with the mutex held.
func (w *networkWatch) resubscribeLocked() {
	w.resubscribeIn = min(max(2*w.resubscribeIn, w.timing.firstResubscribe), lastResubscribe)
	w.resubscribe = time.AfterFunc(w.resubscribeIn, func() {
		defer logging.Recover("watching the network again")
		w.unheard()
		w.listen()
	})
}

func (w *networkWatch) watchClock(onJump func(time.Duration)) {
	w.clock.read(time.Now())
	w.ticker = time.NewTicker(wallClockInterval)
	w.done = make(chan struct{})
	go func() {
		defer logging.Recover("the wall clock being read")
		for {
			select {
			case now := <-w.ticker.C:
				w.mutex.Lock()
				gap, jumped := w.clock.read(now)
				w.mutex.Unlock()
				if jumped {
					onJump(gap)
				}
			case <-w.done:
				return
			}
		}
	}()
}

// resumed merges the resume the system reported with the clock's.
func (w *networkWatch) resumed() bool {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return w.clock.resumed(time.Now())
}

// schedule restarts the settling timer, so a burst produces one call after it,
// and none later than [watchTiming.settleLimit] after the burst began.
func (w *networkWatch) schedule(onSettled func()) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.stopped {
		return
	}
	now := time.Now()
	if w.timer != nil {
		w.timer.Stop()
	} else {
		w.burst = now
	}
	w.settles++
	settle := w.settles
	wait := min(w.timing.settle, w.burst.Add(w.timing.settleLimit).Sub(now))
	w.timer = time.AfterFunc(max(wait, 0), func() {
		defer logging.Recover("the network under the tunnel changing")
		if w.settled(settle) {
			onSettled()
		}
	})
}

// settled ends the burst, unless a later notification or the stop replaced
// timer [settle] meanwhile.
func (w *networkWatch) settled(settle uint64) bool {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.stopped || w.settles != settle {
		return false
	}
	w.timer = nil
	return true
}

// scheduleAfter calls [onSettled] once the wait is over, for a decision owed
// again whether or not anything moves by then. Notifications meanwhile do not
// put it off, and the earliest one asked for keeps its time.
func (w *networkWatch) scheduleAfter(wait time.Duration, onSettled func()) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.stopped {
		return
	}
	now := time.Now()
	due := now.Add(wait)
	if w.later != nil && w.laterDue.After(now) && !w.laterDue.After(due) {
		return
	}
	if w.later != nil {
		w.later.Stop()
	}
	w.laters++
	later := w.laters
	w.laterDue = due
	w.later = time.AfterFunc(wait, func() {
		defer logging.Recover("a decision about the network owed again")
		w.mutex.Lock()
		stopped := w.stopped
		if w.laters == later {
			w.later = nil
		}
		w.mutex.Unlock()
		if !stopped {
			onSettled()
		}
	})
}

func (w *networkWatch) stop() {
	w.mutex.Lock()
	w.stopped = true
	timer, later := w.timer, w.later
	w.timer, w.later = nil, nil
	w.mutex.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if later != nil {
		later.Stop()
	}
	if w.ticker != nil {
		w.ticker.Stop()
		close(w.done)
	}
	w.mutex.Lock()
	unsubscribe, resubscribe := w.unsubscribe, w.resubscribe
	w.unsubscribe, w.resubscribe = nil, nil
	w.mutex.Unlock()
	if resubscribe != nil {
		resubscribe.Stop()
	}
	if unsubscribe != nil {
		unsubscribe()
	}
}

// networkPasses runs the reactions to the network one at a time: a pass that
// read the network before another must not apply its reading after it.
type networkPasses struct {
	mutex  sync.Mutex
	turn   sync.Mutex
	queued bool
	closed bool
}

// signal runs [pass] after the one under way. Signals arriving meanwhile merge into it.
func (p *networkPasses) signal(pass func()) {
	p.mutex.Lock()
	if p.closed || p.queued {
		p.mutex.Unlock()
		return
	}
	p.queued = true
	p.mutex.Unlock()

	p.turn.Lock()
	defer p.turn.Unlock()
	p.mutex.Lock()
	p.queued = false
	closed := p.closed
	p.mutex.Unlock()
	if !closed {
		pass()
	}
}

// await runs [pass] after the one under way and returns once it has, false
// where the passes are closed.
func (p *networkPasses) await(pass func()) bool {
	p.turn.Lock()
	defer p.turn.Unlock()
	p.mutex.Lock()
	closed := p.closed
	p.mutex.Unlock()
	if closed {
		return false
	}
	pass()
	return true
}

// close refuses every pass from now on and waits for the one under way.
func (p *networkPasses) close() {
	p.mutex.Lock()
	p.closed = true
	p.mutex.Unlock()
	p.turn.Lock()
	defer p.turn.Unlock()
}

// networkSettled is what every signal of the network asks for.
func (m *Manager) networkSettled() { m.passes.signal(m.onNetworkSettled) }

// networkUnheard stands in for the notifications while there are none: a start
// held for the network is released only by a pass, which nothing else asks for.
func (m *Manager) networkUnheard() {
	if m.holding() {
		m.networkSettled()
	}
}

func (m *Manager) startNetworkWatch() {
	m.mutex.Lock()
	already := m.watch != nil
	m.mutex.Unlock()
	if already {
		return
	}

	watch := watchNetwork(m.networkSettled, m.networkUnheard, m.clockJumped)

	m.mutex.Lock()
	if m.watch != nil {
		m.mutex.Unlock()
		watch.stop()
		return
	}
	m.watch = watch
	m.mutex.Unlock()
}

func (m *Manager) stopNetworkWatch() {
	m.mutex.Lock()
	watch := m.watch
	m.watch = nil
	m.mutex.Unlock()
	if watch != nil {
		watch.stop()
	}
}

// onNetworkSettled reacts to the network moving, one of [Manager.passes] at a
// time. The rules go first and are final. Under a live tunnel the tunnel restarts
// only when the fingerprint moved, as the callbacks also fire for lease renewals.
func (m *Manager) onNetworkSettled() {
	moved := m.settleNetwork()
	m.checkForeignTunnels()
	m.KickDpi()
	// Spent before the early returns, so it is not owed to the next pass.
	woke := m.takeResumed()
	if woke || moved {
		// A silence across a sleep or a network move says nothing of the server.
		m.mutex.Lock()
		m.silence.forget()
		m.mutex.Unlock()
		if m.OnNetworkMoved != nil {
			m.OnNetworkMoved()
		}
	}
	if moved {
		m.renewRetries()
	}
	returnToken, returning := m.takeReturnOwed()
	restartToken, restartOwed := m.take(&m.restartOwed)
	resumeToken, resumeOwed := m.take(&m.resumeOwed)
	if m.actOnNetworkRules(moved) || m.releaseHeldStart() {
		if returning {
			m.returnSettled()
		}
		return
	}
	if returning {
		m.returnSessionIfWanted(returnToken)
	}
	if restartOwed {
		m.restartAgain(moved, restartToken)
	}
	if resumeOwed {
		m.resumeAgain(resumeToken)
	}

	active := m.activeBackend()
	if active == nil {
		return
	}
	switch active.Snapshot().State {
	case StateConnected, StateReconnecting:
	case StateConnecting:
		m.splitByNetwork(active)
		return
	default:
		return
	}

	// A wake counts as a move for a session that does not roam: its connections died in suspend.
	stale := moved && !m.foundItsWay(active) || woke && !active.roams()
	if network := m.CurrentNetwork(); stale && network.Known() {
		reason := restartReason(moved)
		logging.Printf("%s: %v", reason, network)
		// A refused restart still owes the session the new way out.
		if m.reconnectWanted() && m.restart(reason, false) {
			return
		}
	}
	if sized, ok := active.(uplinkSized); ok && sized.fitToUplink() &&
		m.reconnectWanted() && m.restart(uplinkOutgrown, false) {
		return
	}
	m.splitByNetwork(active)
	// Rebuilt only where the way out moved: a renewed lease keeps it.
	active.rebindToNetwork()
}

// foundItsWay answers whether [active] needs no restart on the network that came back: one that
// roams is under way again by itself, and a restart would cut what is open through it.
func (m *Manager) foundItsWay(active backend) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.cameBack && active.roams() && active.Snapshot().State == StateConnected
}

// uplinkSized is a backend whose adapter follows the uplink's size.
type uplinkSized interface {
	fitToUplink() (restart bool)
}

const uplinkOutgrown = "the uplink's size changed under a first hop"

// restartOutgrown is [uplinkSized] asking for the restart by itself, false where it has to ask again.
func (m *Manager) restartOutgrown() bool {
	active := m.activeBackend()
	if active == nil || !m.reconnectWanted() {
		return true
	}
	switch active.Snapshot().State {
	case StateConnected, StateReconnecting:
		return m.restart(uplinkOutgrown, false)
	default:
		return false
	}
}

func restartReason(moved bool) string {
	if moved {
		return "the network under the tunnel changed"
	}
	return "the machine resumed from sleep"
}

// Resumed is a wake from sleep, reported by the SCM or logind, or read off the
// wall clock. It joins the network settling, as waking brings its own burst of changes.
func (m *Manager) Resumed() {
	m.mutex.Lock()
	watch := m.watch
	m.mutex.Unlock()

	// The system and the clock witness one wake, only the first schedules.
	if watch != nil && !watch.resumed() {
		logging.Printf("the machine resumed from sleep, as the clock already said")
		return
	}
	logging.Printf("the machine resumed from sleep")
	m.wake(watch)
}

func (m *Manager) clockJumped(gap time.Duration) {
	logging.Printf("the wall clock jumped %v, read as a resume from sleep", gap.Round(time.Second))
	m.mutex.Lock()
	watch := m.watch
	m.mutex.Unlock()
	m.wake(watch)
}

func (m *Manager) wake(watch *networkWatch) {
	m.mutex.Lock()
	m.resumed = true
	m.mutex.Unlock()
	if watch == nil {
		return
	}
	watch.schedule(m.networkSettled)
}

// takeResumed reads the wake-up and spends it in one step.
func (m *Manager) takeResumed() bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	resumed := m.resumed
	m.resumed = false
	return resumed
}

// owedStart is a start a later pass owes, decided under token.
type owedStart struct {
	owed  bool
	token int

	// due is when the pacing asks for it after [wait], zero where only the network does.
	due  time.Time
	wait time.Duration

	// awaitsMove keeps a start out of tries until the machine stands on another network.
	awaitsMove bool
}

// nextTryLocked is how long until the soonest owed start, and out of how long.
func (m *Manager) nextTryLocked(now time.Time) (left, wait time.Duration) {
	owedStarts := []owedStart{m.restartOwed, m.returnOwed, m.resumeOwed}
	if m.held != nil {
		owedStarts = []owedStart{m.held.again}
	}
	for _, owed := range owedStarts {
		if !owed.owed || !owed.due.After(now) || m.supersededLocked(owed.token) {
			continue
		}
		if until := owed.due.Sub(now); wait == 0 || until < left {
			left, wait = until, owed.wait
		}
	}
	return left, wait
}

// renewRetries gives the unattended starts a new series of tries on the network
// the machine moved to, unless it is trusted.
func (m *Manager) renewRetries() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if !m.network.Known() || m.rules.Rules().Trusts(m.network) {
		return
	}
	m.adapterRetry.forget()
	m.unansweredRetry.forget()
	m.returnOwed.awaitsMove = false
	m.resumeOwed.awaitsMove = false
}

// take spends [owed], answering its token and whether a stop or a pause has
// not superseded it.
func (m *Manager) take(owed *owedStart) (int, bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	taken := *owed
	if taken.awaitsMove {
		return 0, false
	}
	*owed = owedStart{}
	return taken.token, taken.owed && !m.supersededLocked(taken.token)
}

// retriable is a start that failed for something a later try may not meet, such
// as a resolver not answering yet or an adapter refused at boot.
func retriable(err error) bool {
	return !errors.Is(err, ErrInvalidConfig) && !errors.Is(err, ErrProxyRefused) &&
		!errors.Is(err, ErrAlreadyRunning) && !errors.Is(err, ErrShuttingDown)
}

// oweAgain owes [owed], a start decided under token that failed with [err],
// to the pass after the pacing's wait, unless a stop superseded it.
func (m *Manager) oweAgain(owed *owedStart, token int, err error, what string) bool {
	if !retriable(err) {
		return false
	}
	m.mutex.Lock()
	wait := m.pacing.wait()
	m.mutex.Unlock()
	return m.oweAfter(owed, token, wait, what)
}

func (m *Manager) oweAfter(owed *owedStart, token int, wait time.Duration, what string) bool {
	m.mutex.Lock()
	if m.supersededLocked(token) {
		m.mutex.Unlock()
		return false
	}
	*owed = owedStart{owed: true, token: token}
	watch := m.watch
	if watch != nil {
		owed.due, owed.wait = time.Now().Add(wait), wait
	}
	m.mutex.Unlock()

	if watch == nil {
		logging.Printf("%s did not raise the tunnel; not asking again before the network changes", what)
		return true
	}
	logging.Printf("%s did not raise the tunnel; asking again in %v", what, wait)
	watch.scheduleAfter(wait, m.networkSettled)
	m.emitState()
	return true
}

// oweRestart asks again, after the pacing's wait, for a restart whose raise failed.
func (m *Manager) oweRestart(token int, err error) {
	if !m.oweAgain(&m.restartOwed, token, err, "a restart") {
		m.startCameToNothing()
	}
}

// resumeAgain spends the owed end of a pause, unless another pause or a tunnel
// already up decided otherwise since.
func (m *Manager) resumeAgain(token int) {
	if !m.paused.deadline().IsZero() || m.tunnelRunning() {
		return
	}
	go func() {
		defer logging.Recover("raising the tunnel again after a pause")
		_ = m.resume(token)
	}()
}

// restartAgain spends an owed restart, unless a pause, a trusted network or a tunnel already up decided otherwise.
// A move starts the pacing over, and a restart the pacing refuses is owed for the rest of the wait.
func (m *Manager) restartAgain(moved bool, token int) {
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	if len(raw) == 0 || !ReconnectOnNetworkChange(raw) || !m.paused.deadline().IsZero() ||
		m.tunnelRunning() || m.rules.Rules().Trusts(m.CurrentNetwork()) {
		if !m.tunnelRunning() {
			m.startCameToNothing()
			m.emitState()
		}
		return
	}
	owed := owedStart{owed: true, token: token}
	wait, taken := m.raiseAgain(owed, nil, nil, "the last raise failed", !moved)
	if !taken && !m.oweAfter(&m.restartOwed, token, wait, "a restart") {
		m.startCameToNothing()
	}
}

// takeReturnOwed leaves the return owed while the rules are unread: they may
// forbid it.
func (m *Manager) takeReturnOwed() (int, bool) {
	if !m.rules.Known() {
		return 0, false
	}
	token, returning := m.take(&m.returnOwed)
	if returning {
		m.mutex.Lock()
		m.returning = owedStart{owed: true, token: token}
		m.mutex.Unlock()
	}
	return token, returning
}

func (m *Manager) returnSettled() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.returning = owedStart{}
}

// returnPendingLocked answers whether the stored session may still be raised.
func (m *Manager) returnPendingLocked() bool {
	return slices.ContainsFunc([]owedStart{m.returnOwed, m.returning}, func(owed owedStart) bool {
		return owed.owed && !m.supersededLocked(owed.token)
	})
}

// replaceReturnLocked gives up the return for a start of another [origin].
func (m *Manager) replaceReturnLocked(origin startOrigin) {
	if origin != originReturn {
		m.returnOwed, m.returning = owedStart{}, owedStart{}
	}
}

// owedOf is where a start of [origin] is owed again, nil where nothing owes it.
func (m *Manager) owedOf(origin startOrigin) *owedStart {
	switch origin {
	case originReturn:
		return &m.returnOwed
	case originResume:
		return &m.resumeOwed
	default:
		return nil
	}
}

// restart raises the tunnel again with its config, answering whether it was
// taken. escalating marks a tunnel gone quiet, paced ever longer by
// [restartPacing]. A network move starts the pacing over.
func (m *Manager) restart(because string, escalating bool) bool {
	_, taken := m.raiseAgain(owedStart{}, nil, nil, because, escalating)
	return taken
}

// restartInto raises [to] in place of what [from] names, unless the session
// left it. A refusal answers how long to wait before asking again. A move is
// paced as a network move is.
func (m *Manager) restartInto(from workedOut, to []byte, because string) (time.Duration, bool) {
	return m.raiseAgain(owedStart{}, &from, to, because, false)
}

// workedOut is what a change was worked out from: the session's config and,
// for the server of a network, that network and the hands held on the rules.
// A change that finds any of them moved is not taken.
type workedOut struct {
	config    []byte
	network   netid.Fingerprint
	onNetwork bool
	holds     int
}

// standsLocked answers whether nothing [from] names has moved. Nil names nothing.
func (m *Manager) standsLocked(from *workedOut) bool {
	return from == nil || bytes.Equal(m.config, from.config) &&
		(!from.onNetwork || m.network.Fingerprint == from.network && m.holds == from.holds)
}

func (m *Manager) raiseAgain(owed owedStart, from *workedOut, to []byte, because string, escalating bool) (time.Duration, bool) {
	restart, taken := m.decideRestart(owed, from, to, because, escalating)
	if !taken {
		return restart.wait, false
	}
	go func() {
		defer logging.Recover("raising the tunnel again")
		defer m.restartEnded()
		m.raiseDecided(restart)
	}()
	return 0, true
}

// restartDecided is a restart taken, bound to the session it takes down and
// the token its raise carries. A refused one carries the wait.
type restartDecided struct {
	raw     []byte
	because string
	token   int
	session int
	end     SessionEnd
	wait    time.Duration
}

// standingTokenLocked is the token the session standing, or the start held for a
// network, was decided under.
func (m *Manager) standingTokenLocked() int {
	if m.held != nil {
		return m.held.token
	}
	return m.originToken
}

// decideRestart takes the restart under the token of the session it takes down,
// or of an [owed] one, so a stop since supersedes it.
func (m *Manager) decideRestart(owed owedStart, from *workedOut, to []byte, because string, escalating bool) (restartDecided, bool) {
	m.mutex.Lock()
	token := m.standingTokenLocked()
	if owed.owed {
		token = owed.token
	}
	if m.supersededLocked(token) {
		m.mutex.Unlock()
		return restartDecided{wait: serverSettle}, false
	}
	if m.restarting && !escalating {
		m.movedDuring = true
	}
	if m.restarting || len(m.config) == 0 || (to != nil && !m.standsLocked(from)) {
		m.mutex.Unlock()
		return restartDecided{wait: serverSettle}, false
	}
	// The pacing is a timestamp, so a refused restart costs nothing and is not owed later.
	now := time.Now()
	if !m.pacing.take(now, escalating) {
		wait, left := m.pacing.wait(), m.pacing.left(now)
		m.mutex.Unlock()
		if escalating {
			logging.Printf("not raising the tunnel again (%s): nothing held for %v", because, wait)
		}
		return restartDecided{wait: left}, false
	}
	restart := restartDecided{raw: m.config, because: because, token: token, session: m.sessions, end: EndRestarted}
	if to != nil {
		restart.raw = to
		if from == nil || !bytes.Equal(from.config, to) {
			restart.end = EndMoved
		}
	}
	m.restarting = true
	m.restartToken = token
	m.mutex.Unlock()
	return restart, true
}

// raiseDecided takes down the session the restart was decided over and raises
// it again once its engine is down. A stop or a pause meanwhile supersedes the
// raise, and a start meanwhile owns the backends.
func (m *Manager) raiseDecided(restart restartDecided) {
	logging.Printf("raising the tunnel again: %s", restart.because)
	m.sessionEnds(restart.session, restart.end, nil)
	// Not Stop: the rules must not read a reconnection as a refusal.
	m.stopSession(restart.session)
	if !m.awaitDown(restart.token) || !m.sessionCurrent(restart.session) {
		logging.Printf("the restart was overtaken; not raising the tunnel again")
		return
	}
	if err := m.startUnattended(restart.raw, originRestart, restart.token); err != nil {
		logging.Printf("the tunnel did not come back up: %v", err)
		m.oweRestart(restart.token, err)
	}
}

// awaitDown answers once the engine is down, or false once a stop supersedes
// [token]. An engine slow to stop is waited for.
func (m *Manager) awaitDown(token int) bool {
	superseded := m.intentContext(token).Done()
	down := m.disconnected()
	patience := time.NewTimer(restartShutdown)
	defer patience.Stop()
	select {
	case <-down:
		return true
	case <-superseded:
		return false
	case <-patience.C:
		logging.Printf("the tunnel has not come down in %v; raising it again once it does", restartShutdown)
	}
	select {
	case <-down:
		return true
	case <-superseded:
		return false
	}
}

// restartEnded settles a network that moved while the restart ran.
func (m *Manager) restartEnded() {
	m.mutex.Lock()
	m.restarting = false
	m.pacing.done(time.Now())
	moved := m.movedDuring
	m.movedDuring = false
	m.mutex.Unlock()
	if moved {
		m.networkSettled()
	}
}

// How long a start waits for the tunnel to come down, and a restart before it
// says it is still waiting.
const restartShutdown = 10 * time.Second
