package killswitch

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"verqis-service/internal/addrlist"
	"verqis-service/internal/logging"
)

// Guard holds the current plan and reinstalls the filters when the mode or the tunnel changes.
// [Filters.Block] replaces the set from the inside, taking the previous set down first would leak.
type Guard struct {
	filters Filters

	// applyMutex serializes the filters, mutex guards the fields and is released before installing.
	applyMutex sync.Mutex

	mutex      sync.Mutex
	mode       Mode
	allowedDNS []string
	networks   []netip.Prefix

	// trial is the strict mode in a set that goes with the service, a choice of any mode ends it.
	trial bool

	// sessionResolvers are the resolvers a session names with, open on the DNS ports until the tunnel goes.
	sessionResolvers []string

	// chosen is the client's including list, which strict holds alone while no tunnel is up.
	chosen   []string
	tunnelUp bool
	tunnel   TunnelState
	applied  Plan

	// stale forces a reinstall when something the filters depend on but [Plan] does not carry changed.
	stale bool

	// failed marks a refused install: the mode says blocked and nothing is.
	failed bool

	// held keeps the machine closed between sessions, holdRun tells an overtaken deadline from the standing one.
	held    bool
	holdRun int

	// restarting keeps the soft mode's block after a session that broke.
	restarting bool

	// shortfall is what the standing strict set does not keep of the mode.
	shortfall Shortfall

	// programs is how many chosen programs the set in place holds by name, zero for the whole machine.
	programs int

	// orphaned marks our filters standing with no mode asking for them, found at startup.
	orphaned bool

	// unreleased is a set that would not come off, standing until the retry takes it down.
	unreleased bool

	// A count after a release that could not be read is retried, until then the filters count as standing.
	recountWait    time.Duration
	recountPending bool

	// releaseOwed is a start under a mode but strict that could not count what stands.
	releaseOwed bool

	// kept marks filters left standing because the stored mode could not be read.
	kept bool

	// switchedOff is said once per run of filters BFE disabled, only [Verify] of a persistent set clears it.
	switchedOff bool

	// verifiedAt is the last [Verify] that read the standing set, unread counts the failed reads since.
	verifiedAt time.Time
	unread     int

	// recomposed is the standing composition a reinstall answered once, not chased again.
	recomposed string

	// A refused install is retried, as early in boot BFE refuses and no network event may follow.
	retryWait    time.Duration
	retryPending bool
	schedule     func(time.Duration, func())

	// changed hears what a client is shown move without a request: a check, a retry or a recount.
	changed func()

	// egressHeard hears [Guard.Egress] move from lastEgress, the one last told.
	egressHeard func()
	lastEgress  Egress

	allowedDNSHeard func()

	// history is how the protection moved, the last [transitionsKept].
	history []Transition
}

// OnChange names who hears a background step move the state or the shortfall.
func (g *Guard) OnChange(changed func()) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.changed = changed
}

// OnEgress names who hears [Guard.Egress] move, outside every lock.
func (g *Guard) OnEgress(heard func()) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.egressHeard = heard
}

// OnAllowedDNS names who hears the resolvers of [Guard.Choice] move, under whatever lock the choice was made.
func (g *Guard) OnAllowedDNS(heard func()) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.allowedDNSHeard = heard
}

func (g *Guard) tellEgress() {
	g.mutex.Lock()
	egress := g.egressLocked()
	moved := egress != g.lastEgress
	g.lastEgress = egress
	heard := g.egressHeard
	g.mutex.Unlock()
	if moved && heard != nil {
		heard()
	}
}

// shown is what a client is told of the guard.
type shown struct {
	state     State
	shortfall Shortfall
	programs  int
}

// observed runs a step nobody asked for and tells [Guard.OnChange] when what a client is shown moved.
func (g *Guard) observed(step func()) {
	g.mutex.Lock()
	before := shown{g.state(), g.shortfall, g.programs}
	g.mutex.Unlock()
	step()
	g.note(CauseChecked)
	g.mutex.Lock()
	after := shown{g.state(), g.shortfall, g.programs}
	changed := g.changed
	g.mutex.Unlock()
	g.tellEgress()
	if after != before && changed != nil {
		changed()
	}
}

const (
	firstRetry = time.Second
	lastRetry  = time.Minute
)

// NewGuard starts out [Off].
func NewGuard(filters Filters) *Guard {
	return &Guard{
		filters:  filters,
		mode:     Off,
		schedule: func(wait time.Duration, retry func()) { time.AfterFunc(wait, retry) },
	}
}

// retryLocked answers how long until the next try, or zero when one is
// already scheduled.
func (g *Guard) retryLocked() time.Duration {
	if g.retryPending {
		return 0
	}
	g.retryPending = true
	g.retryWait = min(max(2*g.retryWait, firstRetry), lastRetry)
	return g.retryWait
}

func (g *Guard) retry() {
	defer logging.Recover("installing the kill switch filters again")
	g.observed(func() {
		g.mutex.Lock()
		g.retryPending = false
		g.mutex.Unlock()
		g.reconcile()
	})
}

// SetMode sets the client's mode. allowedDNS stays reachable while everything
// else is blocked, empty means DNS is not restricted.
func (g *Guard) SetMode(mode Mode, allowedDNS []string) {
	defer g.note(CauseChosen)
	g.choose(mode, allowedDNS, nil, false, false)
}

// Lift takes the mode off for now, [Guard.PutBack] brings it back.
func (g *Guard) Lift(allowedDNS []string, cause Cause) {
	defer g.note(cause)
	g.choose(Off, allowedDNS, nil, false, false)
}

func (g *Guard) PutBack(mode Mode, allowedDNS []string) {
	defer g.note(CauseReturned)
	g.choose(mode, allowedDNS, nil, false, false)
}

// SetChoice sets the mode and the chosen programs as one plan, so a change of both installs one set.
func (g *Guard) SetChoice(mode Mode, allowedDNS []string, chosen []string) {
	defer g.note(CauseChosen)
	g.choose(mode, allowedDNS, chosen, true, false)
}

// Try blocks as the strict mode does while the service runs, and writes nothing that outlives it.
// Choosing [Strict] over it swaps the sets with no gap.
func (g *Guard) Try(allowedDNS []string, chosen []string) {
	defer g.note(CauseTrial)
	g.choose(Strict, allowedDNS, chosen, true, true)
}

// EndTry returns from [Guard.Try] to the off mode.
func (g *Guard) EndTry(allowedDNS []string) {
	defer g.note(CauseTrialOver)
	g.choose(Off, allowedDNS, nil, false, false)
}

func (g *Guard) choose(mode Mode, allowedDNS []string, chosen []string, withChosen, trial bool) {
	g.mutex.Lock()
	kept := g.kept
	g.kept = false
	g.mutex.Unlock()
	// Strict replaces the kept set from the inside, any other mode leaves it to be released.
	if kept && mode != Strict {
		g.releaseStanding()
	}

	g.mutex.Lock()
	var heard func()
	if !slices.Equal(g.allowedDNS, allowedDNS) {
		heard = g.allowedDNSHeard
	}
	g.mode = mode
	g.trial = trial
	g.openResolversLocked(slices.Clone(allowedDNS), g.sessionResolvers)
	if withChosen {
		g.chosen = slices.Clone(chosen)
	}
	g.mutex.Unlock()
	g.reconcile()
	if heard != nil {
		heard()
	}
}

// openResolversLocked takes both lists of resolvers, reinstalling the filters
// where together they open other addresses.
func (g *Guard) openResolversLocked(allowed, session []string) {
	was := addressSet(g.allowedDNS, g.sessionResolvers)
	g.allowedDNS, g.sessionResolvers = allowed, session
	if !maps.Equal(was, addressSet(allowed, session)) {
		g.stale = true
	}
}

func addressSet(lists ...[]string) map[netip.Addr]struct{} {
	set := map[netip.Addr]struct{}{}
	for _, address := range addrlist.Parse(slices.Concat(lists...)) {
		set[address] = struct{}{}
	}
	return set
}

// SetChosen names the programs an including list sends through the tunnel, the client's own left out.
// Empty means the strict mode blocks the machine.
func (g *Guard) SetChosen(chosen []string) {
	g.mutex.Lock()
	if slices.Equal(g.chosen, chosen) {
		g.mutex.Unlock()
		return
	}
	g.chosen = slices.Clone(chosen)
	g.mutex.Unlock()
	defer g.note(CauseChosen)
	g.reconcile()
}

// ProgramsMoved installs the set again for what the chosen folders hold now.
func (g *Guard) ProgramsMoved() {
	g.observed(func() {
		g.mutex.Lock()
		g.stale = true
		g.mutex.Unlock()
		g.reconcile()
	})
}

// PermitNetworks passes on what bypasses the tunnel, reinstalling the filters if it
// changed.
func (g *Guard) PermitNetworks(networks []netip.Prefix) {
	if g.setNetworks(networks) {
		defer g.note(CauseChecked)
		g.reconcile()
	}
}

// PermitAnswer lets out a destination a name answer routes past the tunnel,
// whatever the mode: a set installed later carries it.
func (g *Guard) PermitAnswer(destination netip.Prefix) error {
	return g.filters.PermitAnswer(destination)
}

// ForgetAnswers closes destinations whose routes past the tunnel came off.
func (g *Guard) ForgetAnswers(destinations []netip.Prefix) {
	g.filters.ForgetAnswers(destinations)
}

// RetainAnswers closes the answered destinations [standing] no longer routes
// past the tunnel.
func (g *Guard) RetainAnswers(standing []netip.Prefix) {
	g.filters.RetainAnswers(standing)
}

// PermitResolvers opens the DNS ports to the resolvers a session names with,
// reinstalling the filters if they changed. Nil closes them again.
func (g *Guard) PermitResolvers(resolvers []netip.Addr) {
	listed := make([]string, 0, len(resolvers))
	for _, resolver := range resolvers {
		listed = append(listed, resolver.String())
	}
	g.mutex.Lock()
	if slices.Equal(g.sessionResolvers, listed) {
		g.mutex.Unlock()
		return
	}
	g.openResolversLocked(g.allowedDNS, listed)
	g.mutex.Unlock()
	defer g.note(CauseChecked)
	g.reconcile()
}

func (g *Guard) Mode() Mode {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	return g.mode
}

// Choice is what was asked for: the mode with its resolvers, restored together.
func (g *Guard) Choice() (Mode, []string) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	return g.mode, slices.Clone(g.allowedDNS)
}

// Restore applies the stored mode at service start. Under any mode but strict,
// filters a previous run left standing are removed, and a failure to remove
// them is reported.
func (g *Guard) Restore(mode Mode, allowedDNS []string, chosen []string) {
	defer g.note(CauseStart)
	g.applyMutex.Lock()
	standing, err := g.filters.Standing()
	g.applyMutex.Unlock()
	// A count that could not be read is not a count of zero.
	if err != nil {
		logging.Unexpected(logging.FiltersUnreadable,
			"kill switch: what is standing could not be read: %v", err)
	} else if note := restoreNote(mode, standing); note != "" {
		logging.Printf("%s", note)
	}

	switch {
	case mode == Strict:
	case err != nil:
		g.mutex.Lock()
		g.orphaned = true
		g.releaseOwed = true
		wait := g.recountLocked()
		g.mutex.Unlock()
		if wait > 0 {
			g.schedule(wait, g.recount)
		}
	case standing.Total() > 0:
		g.releaseStanding()
	}
	g.mutex.Lock()
	g.chosen = slices.Clone(chosen)
	g.mutex.Unlock()
	if mode != Off {
		g.choose(mode, allowedDNS, nil, false, false)
	}
}

// Verify compares the standing set this guard installed with what WFP holds in
// force, and installs it again when filters went missing. Something outside
// removing ours is caught here, an administrator stopping the service is not.
func (g *Guard) Verify() { g.observed(g.verify) }

func (g *Guard) verify() {
	g.applyMutex.Lock()
	g.mutex.Lock()
	applied := g.applied
	retrying := g.retryPending
	g.mutex.Unlock()
	if !applied.Blocking {
		g.applyMutex.Unlock()
		return
	}
	if !applied.Persistent {
		g.verifySession()
		return
	}
	installed := g.filters.Installed()
	if installed.Unheld && !retrying {
		g.applyMutex.Unlock()
		g.holdAgain()
		return
	}
	// A strict set that fell back to the service's lifetime stands in a session, which the count does not see.
	if !installed.Persistent {
		g.verifySession()
		return
	}
	standing, err := g.filters.Standing()
	g.applyMutex.Unlock()
	if !g.noteRead(err) {
		return
	}

	switch {
	case standing.Filters < installed.Filters:
		logging.Unexpected(logging.FiltersMissing,
			"kill switch: %d of the %d filters installed are standing, installing them again",
			standing.Filters, installed.Filters)
		g.mutex.Lock()
		g.stale = true
		g.mutex.Unlock()
		g.reconcile()
	case standing.BootTime < installed.BootTime:
		logging.Unexpected(logging.FiltersMissing,
			"kill switch: %d of the %d boot-time filters written are standing, writing them again",
			standing.BootTime, installed.BootTime)
		g.mutex.Lock()
		g.stale = true
		g.mutex.Unlock()
		g.reconcile()
	case standing.Disabled > 0:
		g.mutex.Lock()
		said := g.switchedOff
		g.switchedOff = true
		g.mutex.Unlock()
		if !said {
			logging.Unexpected(logging.FiltersMissing,
				"kill switch: BFE switched off %d of the %d filters standing; "+
					"the service is no longer set to start automatically", standing.Disabled, standing.Filters)
		}
	default:
		g.mutex.Lock()
		g.switchedOff = false
		g.mutex.Unlock()
		g.verifyComposition(installed.Composition, standing)
	}
}

// verifyComposition installs the set again when the filters standing decide
// otherwise than the ones installed, but not twice for the same reading.
func (g *Guard) verifyComposition(installed string, standing Persisted) {
	if installed == "" || standing.Composition == "" || standing.Composition == installed {
		g.mutex.Lock()
		g.recomposed = ""
		g.mutex.Unlock()
		return
	}
	g.mutex.Lock()
	chased := g.recomposed == standing.Composition
	g.recomposed = standing.Composition
	if !chased {
		g.stale = true
	}
	g.mutex.Unlock()
	if chased {
		return
	}
	logging.Unexpected(logging.FiltersMissing,
		"kill switch: the %d filters standing decide other than the ones installed, installing them again",
		standing.Filters)
	g.reconcile()
}

// verifySession is [Verify] for a set that goes with the process, entered with
// applyMutex held. Something outside may still take it down while the service runs.
func (g *Guard) verifySession() {
	installed := g.filters.Installed()
	standing, counted, err := g.filters.SessionStanding()
	g.applyMutex.Unlock()
	if !counted || !g.noteRead(err) {
		return
	}
	if standing.Filters >= installed.Filters {
		g.verifyComposition(installed.Composition, standing)
		return
	}
	logging.Unexpected(logging.FiltersMissing,
		"kill switch: %d of the %d filters of the set kept for the service's lifetime are standing, installing them again",
		standing.Filters, installed.Filters)
	g.mutex.Lock()
	g.stale = true
	g.mutex.Unlock()
	g.reconcile()
}

// noteRead keeps when the standing set was last read, and how many reads in a row failed.
func (g *Guard) noteRead(err error) bool {
	g.mutex.Lock()
	if err != nil {
		g.unread++
	} else {
		g.verifiedAt = time.Now()
		g.unread = 0
	}
	g.mutex.Unlock()
	if err != nil {
		logging.Unexpected(logging.FiltersUnreadable,
			"kill switch: what is standing could not be read: %v", err)
	}
	return err == nil
}

// VerifyHold is the part of [Verify] that asks the driver, run between its rounds.
// A driver reset from outside drops the hold on what the chosen programs start.
func (g *Guard) VerifyHold() { g.observed(g.verifyHold) }

func (g *Guard) verifyHold() {
	g.applyMutex.Lock()
	g.mutex.Lock()
	applied := g.applied
	retrying := g.retryPending
	g.mutex.Unlock()
	unheld := applied.Blocking && applied.Persistent && !retrying && g.filters.Installed().Unheld
	g.applyMutex.Unlock()
	if unheld {
		g.holdAgain()
	}
}

func (g *Guard) holdAgain() {
	logging.Unexpected(logging.FiltersMissing,
		"kill switch: what the chosen programs start is no longer held, holding it again")
	g.mutex.Lock()
	g.stale = true
	g.mutex.Unlock()
	g.reconcile()
}

// RestoreUnread is the service start with a stored mode it could not read. What stands is kept.
func (g *Guard) RestoreUnread() {
	defer g.note(CauseStart)
	g.applyMutex.Lock()
	standing, err := g.filters.Standing()
	g.applyMutex.Unlock()
	if err == nil && standing.Total() == 0 {
		logging.Printf("kill switch: the stored mode could not be read and nothing is standing")
		return
	}
	if err != nil {
		logging.Unexpected(logging.FiltersUnreadable,
			"kill switch: what is standing could not be read: %v", err)
	}
	logging.Printf("kill switch: the stored mode could not be read, the filters standing stay until a mode is chosen")
	g.mutex.Lock()
	g.kept = true
	g.mutex.Unlock()
	g.tellEgress()
}

func (g *Guard) releaseStanding() {
	g.applyMutex.Lock()
	if err := g.filters.Release(); err != nil {
		logging.Printf("kill switch: the standing filters did not come off: %v", err)
	}
	orphaned := g.noteOrphans()
	g.applyMutex.Unlock()
	if orphaned {
		logging.Unexpected(logging.FiltersStuck,
			"kill switch: they would not come off; "+
				"`verqis-service killswitch release` under an administrator is what takes them down")
	}
}

// noteOrphans records whether anything still stands after a release, and
// answers whether a count says so. Called with applyMutex held.
func (g *Guard) noteOrphans() bool {
	standing, err := g.filters.Standing()
	if err != nil {
		logging.Unexpected(logging.FiltersUnreadable,
			"kill switch: what is standing could not be read: %v", err)
		g.mutex.Lock()
		// A count that could not be read is not a count of zero.
		g.orphaned = true
		wait := g.recountLocked()
		g.mutex.Unlock()
		if wait > 0 {
			g.schedule(wait, g.recount)
		}
		return false
	}
	orphaned := standing.Total() > 0

	g.mutex.Lock()
	g.orphaned = orphaned
	g.recountWait = 0
	g.mutex.Unlock()
	return orphaned
}

// recountLocked answers how long until the next count, or zero when one is
// already scheduled.
func (g *Guard) recountLocked() time.Duration {
	if g.recountPending {
		return 0
	}
	g.recountPending = true
	g.recountWait = min(max(2*g.recountWait, firstRetry), lastRetry)
	return g.recountWait
}

func (g *Guard) recount() {
	defer logging.Recover("counting the kill switch filters again")
	g.observed(g.recountNow)
}

func (g *Guard) recountNow() {
	g.applyMutex.Lock()
	defer g.applyMutex.Unlock()
	g.mutex.Lock()
	g.recountPending = false
	// A standing set installed since is ours, and its install cleared orphaned.
	installed := g.applied.Blocking && g.applied.Persistent
	owed := g.releaseOwed && g.mode != Strict
	g.mutex.Unlock()
	if installed {
		return
	}
	if owed {
		if standing, err := g.filters.Standing(); err == nil {
			g.mutex.Lock()
			g.releaseOwed = false
			g.mutex.Unlock()
			if standing.Total() > 0 {
				logging.Printf("kill switch: %d filters a previous run left are standing, taking them down",
					standing.Total())
				if err := g.filters.Release(); err != nil {
					logging.Printf("kill switch: they did not come off: %v", err)
				}
			}
		}
	}
	g.noteOrphans()
}

// restoreNote is the one line a service start writes about what it found,
// filters BFE switched off included.
func restoreNote(mode Mode, standing Persisted) string {
	switch {
	case mode == Off && standing.Total() == 0:
		return ""
	case mode == Off:
		return fmt.Sprintf("kill switch: %d filters are standing and no mode asks for them",
			standing.Total())
	case mode != Strict && standing.Total() > 0:
		return fmt.Sprintf("kill switch: %d filters are standing and the %s mode does not keep them",
			standing.Total(), mode)
	case standing.Disabled > 0:
		return fmt.Sprintf("kill switch: %d of the %d filters standing were switched off, "+
			"so the %s mode blocked nothing since this machine booted — "+
			"BFE switches ours off when the service is not set to start automatically",
			standing.Disabled, standing.Filters, mode)
	case standing.Total() == 0:
		return fmt.Sprintf("kill switch: nothing was standing, "+
			"so the machine was open until the %s mode went back on", mode)
	default:
		return fmt.Sprintf("kill switch: %d filters were already standing, restoring the %s mode over them",
			standing.Total(), mode)
	}
}

// State answers what is in place, which is a different question from the mode.
func (g *Guard) State() State {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	return g.state()
}

// Egress is how a socket the service opens for a client and binds to nothing leaves now.
// The filters let the service's own process through, so what it carries on a client's behalf asks this.
type Egress int

const (
	EgressOpen Egress = iota
	// A session is up and the routes lead where it says.
	EgressTunnel
	// Filters hold everything outside a tunnel, and none is up.
	EgressShut
)

func (g *Guard) Egress() Egress {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	return g.egressLocked()
}

func (g *Guard) egressLocked() Egress {
	if g.tunnelUp {
		return EgressTunnel
	}
	switch g.state() {
	case StateBlocking, StateKept, StateOrphaned:
		return EgressShut
	}
	return EgressOpen
}

// Unnamed are the chosen programs the filters in place could not name.
func (g *Guard) Unnamed() []string { return g.filters.Installed().Unnamed }

// Programs is how many chosen programs the set in place holds, zero for the whole machine.
func (g *Guard) Programs() int {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	return g.programs
}

// Shortfall is what the standing set does not keep of the strict mode.
func (g *Guard) Shortfall() Shortfall {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	return g.shortfall
}

// Called with the mutex held.
func (g *Guard) state() State {
	switch {
	case g.kept:
		return StateKept
	case g.mode != Strict && (g.orphaned || g.unreleased):
		return StateOrphaned
	case g.mode == Off:
		return StateOff
	case g.failed && !g.applied.Blocking:
		return StateFailed
	case g.applied.Blocking && g.applied.Persistent && g.switchedOff:
		return StateSwitchedOff
	case g.applied.Blocking:
		return StateBlocking
	case g.tunnelUp && g.tunnel.OwnFilters:
		return StateTunnel
	default:
		return StateWaiting
	}
}

// Report is the whole kill switch in one value, read under one lock so a
// snapshot is consistent.
type Report struct {
	Mode       Mode
	State      State
	Shortfall  Shortfall
	Filters    int
	Session    bool
	Persistent bool
	Permitted  int

	// VerifiedAt is zero until a check read the standing set.
	VerifiedAt time.Time
	Unread     int

	// History is how the protection moved since the service came up, oldest first.
	History []Transition
}

func (g *Guard) Report() Report {
	installed := g.filters.Installed()

	g.mutex.Lock()
	defer g.mutex.Unlock()
	return Report{
		Mode:       g.mode,
		State:      g.state(),
		Shortfall:  g.shortfall,
		Filters:    installed.Filters,
		Session:    installed.Session,
		Persistent: installed.Persistent,
		Permitted:  len(g.networks),
		VerifiedAt: g.verifiedAt,
		Unread:     g.unread,
		History:    slices.Clone(g.history),
	}
}

// TunnelUp is called twice per session: when the tunnel connects and when its
// adapter is found.
func (g *Guard) TunnelUp(tunnel TunnelState) {
	defer g.note(CauseTunnelUp)
	g.mutex.Lock()
	g.tunnelUp = true
	g.tunnel = tunnel
	if tunnel.OwnFilters || tunnel.LUID != 0 {
		g.endHoldLocked()
		g.restarting = false
	}
	g.mutex.Unlock()
	g.reconcile()
}

// HoldClosed blocks the machine while one session gives way to the next, in any mode.
// The next tunnel permitted, [Guard.ReleaseHold] or [within] running out ends it.
func (g *Guard) HoldClosed(within time.Duration) {
	defer g.note(CauseHold)
	g.mutex.Lock()
	g.held = true
	g.holdRun++
	run := g.holdRun
	g.mutex.Unlock()
	logging.Printf("kill switch: the network is held closed for a server switch")
	g.schedule(within, func() { g.expireHold(run) })
	g.reconcile()
}

// HoldRestart keeps the soft mode closed after a session that broke, until the next one is
// permitted or [Guard.ReleaseHold]. Said before [Guard.TunnelDown], so nothing opens in between.
func (g *Guard) HoldRestart() {
	g.mutex.Lock()
	g.restarting = true
	g.mutex.Unlock()
}

// ReleaseSwitch ends [Guard.HoldClosed] alone: the start after the switch failed.
func (g *Guard) ReleaseSwitch() {
	g.mutex.Lock()
	ended := g.endHoldLocked()
	g.mutex.Unlock()
	if ended {
		g.reconcile()
		g.note(CauseHoldOver)
	}
}

// ReleaseHold ends every hold: the network is to be open without a session.
func (g *Guard) ReleaseHold() {
	g.mutex.Lock()
	ended := g.endHoldLocked() || g.restarting
	g.restarting = false
	g.mutex.Unlock()
	if ended {
		g.reconcile()
		g.note(CauseHoldOver)
	}
}

// ReleaseRestart ends [Guard.HoldRestart] alone, for a restart called off while a server switch may be under way.
func (g *Guard) ReleaseRestart() {
	g.mutex.Lock()
	ended := g.restarting
	g.restarting = false
	g.mutex.Unlock()
	if ended {
		g.reconcile()
		g.note(CauseHoldOver)
	}
}

// Held answers whether the soft mode keeps the network closed after a session that broke.
func (g *Guard) Held() bool {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	return g.restarting && g.mode == Soft && !g.tunnelUp && g.applied.Blocking
}

func (g *Guard) expireHold(run int) {
	g.mutex.Lock()
	if g.holdRun != run {
		g.mutex.Unlock()
		return
	}
	ended := g.endHoldLocked()
	g.mutex.Unlock()
	if ended {
		logging.Printf("kill switch: no session took over the switch hold in time")
		g.reconcile()
		g.note(CauseHoldOver)
	}
}

func (g *Guard) endHoldLocked() bool {
	if !g.held {
		return false
	}
	g.held = false
	g.holdRun++
	return true
}

// TunnelDown also forgets the session's bypass networks, which must not stay
// open under the strict mode.
func (g *Guard) TunnelDown() {
	defer g.note(CauseTunnelDown)
	g.setNetworks(nil)

	g.mutex.Lock()
	g.tunnelUp = false
	g.tunnel = TunnelState{}
	g.openResolversLocked(g.allowedDNS, nil)
	g.mutex.Unlock()
	g.reconcile()
}

// Stop is the service going away, not the mode turning off. The strict set stays, as
// outliving the process is what the mode promises. Under a self-filtering tunnel, or
// where the set fell back to a dynamic session, the no-tunnel set goes in first.
func (g *Guard) Stop() {
	standing := g.filters.Installed().Persistent
	g.mutex.Lock()
	applied := g.applied
	strict := g.mode == Strict && !g.trial
	if applied.Blocking && applied.Persistent && standing {
		g.mutex.Unlock()
		logging.Printf("kill switch: the service is stopping and the filters stay")
		g.outlive()
		return
	}
	if strict {
		g.mutex.Unlock()
		logging.Printf("kill switch: the service is stopping and the strict mode closes the machine")
		g.TunnelDown()
		g.outlive()
		return
	}
	g.mode = Off
	g.trial = false
	g.mutex.Unlock()

	if applied.Blocking {
		logging.Printf("kill switch: the service is stopping, the machine is open until it comes back")
	}
	g.reconcile()
}

// outlive lets filters that lean on the running service stand without it.
func (g *Guard) outlive() {
	if filters, ok := g.filters.(interface{ Outlive() }); ok {
		g.applyMutex.Lock()
		defer g.applyMutex.Unlock()
		filters.Outlive()
	}
}

// setNetworks answers whether anything changed. It writes under applyMutex, so
// a set handed over during a Block is not lost.
func (g *Guard) setNetworks(networks []netip.Prefix) bool {
	g.applyMutex.Lock()
	defer g.applyMutex.Unlock()

	g.mutex.Lock()
	if slices.Equal(g.networks, networks) {
		g.mutex.Unlock()
		return false
	}
	g.networks = slices.Clone(networks)
	g.stale = true
	g.mutex.Unlock()

	g.filters.PermitNetworks(networks)
	return true
}

func (g *Guard) reconcile() {
	defer g.tellEgress()
	g.applyMutex.Lock()
	defer g.applyMutex.Unlock()

	g.mutex.Lock()
	held := g.held || (g.restarting && g.mode == Soft)
	wanted := planFor(g.mode, g.chosen, g.tunnelUp, g.tunnel, held)
	wanted.Persistent = wanted.Persistent && !g.trial
	if wanted.same(g.applied) && !g.stale {
		g.mutex.Unlock()
		return
	}
	allowedDNS := append(slices.Clone(g.allowedDNS), g.sessionResolvers...)
	previous := g.applied
	g.applied = wanted
	g.stale = false
	g.mutex.Unlock()

	if !wanted.Blocking {
		if previous.Blocking {
			if err := g.filters.Release(); err != nil {
				logging.Unexpected(logging.FiltersStuck,
					"kill switch: the filters did not come off: %v", err)
				// They still stand, and say so. The retry decides again from the plan wanted then.
				g.mutex.Lock()
				g.applied = previous
				g.stale = true
				g.unreleased = true
				wait := g.retryLocked()
				g.mutex.Unlock()
				if wait > 0 {
					logging.Printf("kill switch: trying again in %v", wait)
					g.schedule(wait, g.retry)
				}
				return
			}
			logging.Printf("kill switch: filters released")
		}
		g.mutex.Lock()
		g.unreleased = false
		g.failed = false
		g.shortfall = ShortfallNone
		g.programs = 0
		g.verifiedAt = time.Time{}
		g.unread = 0
		g.retryWait = 0
		g.mutex.Unlock()
		if previous.Blocking && previous.Persistent {
			g.noteOrphans()
		}
		return
	}

	// No release first: Block swaps the set from the inside.
	err := g.filters.Block(wanted, allowedDNS)
	var incomplete *IncompleteError
	if errors.As(err, &incomplete) {
		g.noteReach(wanted)
		g.settleShortfall(incomplete)
		return
	}
	if err != nil {
		logging.Unexpected(logging.FiltersRefused,
			"kill switch: could not install filters: %v", err)
		// The previous set is still installed, stale makes the retry install it again.
		g.mutex.Lock()
		g.applied = previous
		g.stale = true
		g.failed = true
		if previous.Blocking {
			g.shortfall = ShortfallOutdated
		}
		wait := g.retryLocked()
		g.mutex.Unlock()
		if wait > 0 {
			logging.Printf("kill switch: trying again in %v", wait)
			g.schedule(wait, g.retry)
		}
		return
	}
	g.noteReach(wanted)
	g.mutex.Lock()
	g.failed = false
	g.unreleased = false
	g.shortfall = ShortfallNone
	g.retryWait = 0
	if wanted.Persistent {
		g.orphaned = false
		g.releaseOwed = false
	}
	g.mutex.Unlock()
}

// noteReach keeps how many programs the set that went in holds and logs whom it blocks,
// which on Linux may be the whole machine where the chosen programs could not be told apart.
func (g *Guard) noteReach(wanted Plan) {
	installed := g.filters.Installed()
	g.mutex.Lock()
	g.programs = installed.Programs
	g.mutex.Unlock()
	logging.Printf("%s", reachNote(wanted, installed))
}

// reachNote counts what was asked for beside what is held: a chosen folder holds many programs.
func reachNote(wanted Plan, installed Installed) string {
	beside := "beside the tunnel"
	if wanted.TunnelLUID == 0 {
		beside = "no tunnel permitted"
	}
	switch chosen := len(wanted.Chosen); {
	case chosen == 0:
		return fmt.Sprintf("kill switch: the whole machine blocked, %s", beside)
	case installed.Programs == 0:
		return fmt.Sprintf("kill switch: the whole machine blocked, %s: "+
			"the programs of the %d chosen entries could not be told apart", beside, chosen)
	default:
		return fmt.Sprintf("kill switch: %d programs of the %d chosen entries blocked, %s, %d could not be named",
			installed.Programs, chosen, beside, len(installed.Unnamed))
	}
}

// settleShortfall keeps the set that went in as applied and tries a missing
// boot-time set again. Called with applyMutex held.
func (g *Guard) settleShortfall(incomplete *IncompleteError) {
	logging.Unexpected(logging.FiltersIncomplete, "kill switch: %v", incomplete)
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.failed = false
	g.shortfall = incomplete.Shortfall
	if incomplete.Shortfall != ShortfallBootTime && incomplete.Shortfall != ShortfallChildren {
		return
	}
	g.stale = true
	if wait := g.retryLocked(); wait > 0 {
		logging.Printf("kill switch: trying the set short of %q again in %v", incomplete.Shortfall, wait)
		g.schedule(wait, g.retry)
	}
}
