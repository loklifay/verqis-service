package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"verqis-service/internal/addrlist"
	"verqis-service/internal/dataroot"
	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/jsonstore"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/lockwatch"
	"verqis-service/internal/logging"
	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
	"verqis-service/internal/netstate"
	"verqis-service/internal/route"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/zapret"

	"verqis.local/netkit/resolverprobe"
	"verqis.local/wgextras"
)

// backend is one way of holding a session up: the proxy block of the config
// picks the proxy backend, otherwise the protocol key picks one.
type backend interface {
	// Start raises the session, [ctx] ends once a stop supersedes the start.
	Start(ctx context.Context, raw []byte) error
	Stop()
	Snapshot() Snapshot
	Reset()

	// adapterLUID is the tunnel's interface, or zero before Windows registers it.
	adapterLUID() uint64

	// killSwitchState is what the guard needs beside this tunnel.
	killSwitchState() killswitch.TunnelState

	// serverEndpoint is the server address the tunnel settled on, zero before it has one.
	serverEndpoint() netip.Addr

	// resolverActivity is what the observing resolver did this session, zero if none is raised.
	resolverActivity() dnsroute.Activity

	resolverCounts() dnsroute.Counts

	// handshakeHistory is this session's, zero where the engine has no handshake.
	handshakeHistory() HandshakeHistory

	// rebindToNetwork points the network resolver and the way past the tunnel at the current network.
	rebindToNetwork()

	// roams reports whether the session recovers by itself after an interruption that changed no network.
	roams() bool

	// setHopPlan changes the live session's hopping.
	setHopPlan(plan wgextras.HopPlan)

	// setCoverPlan changes what the live session sends when idle.
	setCoverPlan(cover TrafficCover)

	// explainRoute asks the engine where a flow named [name] to each of [addresses] goes.
	explainRoute(name string, addresses []netip.Addr) (RouteAnswer, error)

	// resolverAnswers asks a resolver one question through the live session, [datagram] insists on UDP.
	resolverAnswers(ctx context.Context, address netip.Addr, datagram bool) (bool, error)

	// checkResolver says how far two questions over [transport] get through the live session.
	checkResolver(ctx context.Context, address netip.Addr, transport resolverprobe.Transport) (resolverprobe.Verdict, error)

	// lookupInTunnel asks a resolver about a name through the live session.
	lookupInTunnel(ctx context.Context, name string, resolver netip.AddrPort) (resolverprobe.Side, error)

	// reconfigure takes the backend's part of a live change, or answers why not and changes nothing.
	reconfigure(ctx context.Context, raw []byte, change liveChange) (LiveAnswer, error)

	// These hand a session to the other engine raised beside it.
	raiseBeside(luid uint64)
	admitBeside() (restore func(), err error)
	standAlone()

	// ruleDestinations are what rules route into the tunnel for every program.
	ruleDestinations() []netip.Prefix
}

// Manager is what the RPC layer talks to: one tunnel at a time, whichever
// protocol it happens to be.
type Manager struct {
	// OnChange says the state moved, the listener reads [Manager.Snapshot] in the order it sends.
	OnChange       func()
	OnStatistics   func(Statistics)
	OnError        func(error)
	OnNetworkMoved func()

	wireGuard *Controller
	xray      *xrayController

	// proxy holds a session as a port, chosen by the config and not by the protocol.
	proxy *proxyController

	// The kill switch outlives any tunnel and, through the store, the process.
	killSwitch       *killswitch.Guard
	killSwitchStore  *killswitch.Store
	killSwitchWrites jsonstore.OwedWrite

	// choosingKillSwitch keeps the chosen mode and the stored one equal when two clients name one at once.
	choosingKillSwitch sync.Mutex
	// killSwitchUnread marks a stored mode still to be read, guarded by choosingKillSwitch.
	killSwitchUnread bool

	// invisibility outlives any tunnel, and its wish the process.
	invisibility       *killswitch.Invisibility
	invisibilityPath   string
	invisibilityChange sync.Mutex
	invisibilityWrites jsonstore.OwedWrite
	// invisibilityUnread is a stored wish still to be read, guarded by invisibilityChange.
	invisibilityUnread bool

	// appBlock keeps the programs without internet off every network while a session's adapter is up.
	appBlock *killswitch.AppBlock
	// holdAppBlock is [killswitch.AppBlock.Hold], replaceable in tests.
	holdAppBlock func(tunnel uint64, programs []string, networks []netip.Prefix)

	// appBlockResume blocks again the program whose pause ends first.
	appBlockPauses sync.Mutex
	appBlockResume *time.Timer

	// forgetNetworks takes away the networks Windows registered for the tunnel's adapters, nil where there are none.
	forgetNetworks    func() (int, error)
	networksForgotten string

	// verifying ends the periodic check of the standing set.
	verifying chan struct{}

	// watchKillSwitch subscribes [changed] to filters deleted from outside until stop.
	watchKillSwitch func(changed func()) (stop func(), err error)

	// The split tunnel driver is one per machine and does not change hands with the protocol.
	splitTunnel *splittunnel.Manager
	putSplit    func(splittunnel.Plan) error

	// appSplitWatch asks the driver whether the session's policy still stands, one per session.
	appSplitWatch *appSplitWatch

	// appSplitting keeps the driver's policy to one session at a time.
	appSplitting sync.Mutex

	// ownPrograms are the client programs, kept inside the tunnel by every application split.
	ownPrograms []string

	// tunnelGate keeps programs outside an including list off the tunnel.
	tunnelGate killswitch.TunnelGate

	// guarded: a session carried, and nobody has decided to open the network since.
	guarded bool

	discovery killswitch.DiscoveryGuard
	// holdRestart is [killswitch.Guard.HoldRestart], replaceable in tests.
	holdRestart func()
	// startDiscovery puts [discovery] on an adapter, replaceable in tests.
	startDiscovery func(luid uint64) error
	// discoveryTurn is held while the set goes in or comes off.
	discoveryTurn  sync.Mutex
	discoveryRetry discoveryRetry

	// The network rules act on a machine nobody signed into, so they live here.
	rules       *netrules.Decider
	rulesStore  *netrules.Store
	rulesChange sync.Mutex
	rulesWrites jsonstore.OwedWrite
	lastSession *configStore
	// storeRetry paces the reads of a stored document that would not read.
	storeRetry     jsonstore.Pace
	reread         func(read func() (done bool))
	sessionRereads atomic.Int32
	// sessionWrites keeps lastSession to the latest decision, taken under mutex.
	sessionWrites  sync.Mutex
	sessionDecided uint64
	sessionWritten uint64

	// reconfiguring keeps live changes one at a time.
	reconfiguring sync.Mutex

	mutex  lockwatch.Mutex
	active backend

	// These carry the session onto the other engine.
	joining        *joining
	carried        carriedSession
	lastStatistics Statistics

	config []byte

	// identity is read off config once per config.
	identity identityMemo

	// returnWanted is the client's "reconnect automatically", stopping or pausing by hand clears it.
	returnWanted bool

	// paused is the tunnel down on purpose and the promise to raise it again.
	paused pause
	// trial is the strict kill switch held until it is confirmed.
	trial killSwitchTrial

	// held is a start waiting for a network, a stop or the next start drops it.
	held *heldStart
	// releasing is the held start let out once a network came and not yet claimed.
	releasing *heldStart
	// released is the same start until its engine speaks for itself or it has failed.
	released *heldStart

	lifted liftedMode

	// watch is the service-long subscription to network changes.
	watch *networkWatch

	// passes runs what the network asks for one reading at a time.
	passes networkPasses

	network netid.Network
	// settled is the network the last whole pass acted on, [network] may be read ahead of it.
	settled netid.Fingerprint
	// stood is the last network there was, cameBack whether the machine is on it again after a loss.
	stood    netid.Fingerprint
	cameBack bool
	// raisingByRule is whether a rule is raising the tunnel over network.
	raisingByRule bool

	// serverSwitch waits out a new network before raising its server.
	serverSwitch *time.Timer
	// holds numbers the hands put on the rules, a move worked out before one is not taken past.
	holds         int
	downForPortal bool
	// portalNetwork is where [downForPortal] waits.
	portalNetwork netid.Fingerprint
	// portalReturn numbers the returns past a sign-in page, an asked start ends them.
	portalReturn    int
	portalReturning int
	// portalClaiming marks a return about to claim the tunnel under the current intent.
	portalClaiming bool

	origin          startOrigin
	adapterRetry    adapterRetry
	unansweredRetry adapterRetry
	originToken     int
	// restartToken is the token of the restart under way, see [Manager.restarting].
	restartToken int

	// These are starts a later pass owes, each under the token it was decided with.
	returnOwed owedStart
	// returning is the return taken off returnOwed and not yet settled.
	returning   owedStart
	restartOwed owedStart
	resumeOwed  owedStart

	// startUnattended is what rules, the return and a restart raise through, replaceable in tests.
	startUnattended func(raw []byte, origin startOrigin, token int) error
	// chooseBackend is [Manager.backendFor], replaceable in tests.
	chooseBackend func(protocol string, session ProxySession) (backend, error)

	// cleared closes once what an earlier run left is taken back, nil when nothing is.
	cleared chan struct{}

	// readNetwork reads where the machine stands, replaceable in tests.
	readNetwork func(exclude uint64) netid.Network
	// networkPresent is [netid.Present], replaceable in tests.
	networkPresent func(exclude uint64) bool

	// readReachability is replaceable in tests.
	readReachability func(exclude uint64) netstate.State
	// reachability is what the client was last told.
	reachability netstate.State
	// reachabilityWatch asks again while a tunnel runs.
	reachabilityWatch *reachabilityWatch

	// dpi is winws2 beside the session, for the flows a rule bypasses with the DPI bypass.
	dpi *dpiEngine

	// readCaptures is replaceable in tests.
	readCaptures func(own func(route.Interface) bool) ([]route.Capture, error)

	// interfaceSizes reads the adapter's sizes each tick, replaceable in tests.
	interfaceSizes func(luid uint64) route.Sizes
	// foreign is what the last readCaptures found.
	foreign []route.Capture

	// starting marks a start in flight, the start runs outside the mutex.
	starting bool

	// intent counts stops asked for, a start refuses to commit if it moved meanwhile.
	intent int
	// stoppedAt and startedAt are the latest stop and start of each client that ordered its commands.
	stoppedAt map[string]uint64
	startedAt map[string]uint64
	// ordering makes an ordered stop's check and its word one step against an ordered start's.
	ordering sync.Mutex

	// intentEnded is called off as [intent] moves on, ending the lookups of the start or live change that captured it.
	intentEnded context.Context
	endIntent   context.CancelFunc

	// sessions counts starts, so a live change can tell its session from a later one.
	sessions int
	history  sessionHistory

	// accepts counts the starts let through, raised or held for a network.
	accepts int

	// switching makes the claim of a start and a stop of one session one step.
	switching sync.Mutex

	// policy makes the check of [intent] and the return of the pause and the kill switch one step against a stop.
	policy lockwatch.Mutex

	// decisions counts what the kill switch was told under [policy], so a stop's late lift yields to any of them.
	decisions int

	// failed is a session that failed, unlike one stopped by hand a pause returns to it.
	failed bool

	// stopAsked is whether the tunnel is down because somebody stopped it, the next start clears it.
	stopAsked bool

	// stops counts the stops somebody asked for, interim ones apart.
	stops uint64

	// restarting refuses a second restart during the first and while the pacing refuses.
	restarting bool
	pacing     restartPacing

	silence silenceAfterRestart
	// movedDuring is a network move the running restart may have started before.
	movedDuring bool

	// resumed is set by a wake from sleep and spent by the next network read.
	resumed bool

	// down closes at the next disconnect, shared by every wait.
	down chan struct{}

	// closed refuses every change once the service is going away.
	closed bool
	// admitted counts the changes let in before, [Manager.Close] waits for them.
	admitted sync.WaitGroup
}

// Listeners hear the manager from its construction on, before the first of the
// service's restore steps.
type Listeners struct {
	OnChange     func()
	OnStatistics func(Statistics)
	OnError      func(error)
}

func NewManager(executable string, listeners Listeners) (*Manager, error) {
	// The hardened directory: a replaceable file would decide the boot mode.
	data, err := dataroot.Root()
	if err != nil {
		return nil, err
	}
	return newManagerHeard(executable, data, newKillSwitchFilters, listeners)
}

// newManager keeps its records under [data] and lays the kill switch through [filters].
func newManager(
	executable, data string,
	filters func(*splittunnel.Manager) killswitch.Filters,
) (*Manager, error) {
	return newManagerHeard(executable, data, filters, Listeners{})
}

func newManagerHeard(
	executable, data string,
	filters func(*splittunnel.Manager) killswitch.Filters,
	listeners Listeners,
) (*Manager, error) {
	wireGuard, err := NewController(executable)
	if err != nil {
		return nil, err
	}

	wireGuard.bypass.RecordIn(filepath.Join(data, "bypass.json"))
	wireGuard.nameRoutes.RecordIn(filepath.Join(data, "name-routes.json"))
	xrayBackend := newXrayController()
	xrayBackend.bypass.RecordIn(filepath.Join(data, "xray-bypass.json"))
	splitter := splittunnel.NewManager(executable)
	splitter.KeepOriginalAt(filepath.Join(data, "original-service.json"))
	manager := &Manager{
		OnChange:           listeners.OnChange,
		OnStatistics:       listeners.OnStatistics,
		OnError:            listeners.OnError,
		mutex:              lockwatch.Mutex{Name: "the session of the manager"},
		policy:             lockwatch.Mutex{Name: "the start against a stop"},
		wireGuard:          wireGuard,
		xray:               xrayBackend,
		proxy:              newProxyController(),
		killSwitch:         killswitch.NewGuard(filters(splitter)),
		watchKillSwitch:    watchKillSwitchFilters,
		killSwitchStore:    killswitch.NewStore(killSwitchStorePath(data)),
		killSwitchWrites:   jsonstore.OwedWrite{What: "kill switch: the mode"},
		invisibility:       killswitch.NewInvisibility(),
		invisibilityPath:   invisibilityPath(data),
		invisibilityWrites: jsonstore.OwedWrite{What: "invisibility: the wish"},
		appBlock:           newAppBlock(splitter),
		forgetNetworks:     forgetOwnNetworks,
		networksForgotten:  filepath.Join(data, "networks-forgotten"),
		splitTunnel:        splitter,
		ownPrograms:        ownProgramsIn(clientDirectory(executable)),
		rules:              &netrules.Decider{},
		rulesStore:         netrules.NewStore(networkRulesPath(data)),
		rulesWrites:        jsonstore.OwedWrite{What: "network rules"},
		lastSession:        newConfigStore(lastSessionPath(data)),
		readNetwork:        netid.Current,
		networkPresent:     netid.Present,
		readReachability:   netstate.Query,
		readCaptures:       route.ReadCaptures,
		interfaceSizes:     route.InterfaceSizes,
		dpi:                newDpiEngine(),
	}
	manager.reread = func(read func() bool) { manager.storeRetry.Reread(read) }
	manager.startUnattended = manager.start
	manager.chooseBackend = manager.backendFor
	manager.holdAppBlock = manager.appBlock.Hold
	manager.holdRestart = manager.killSwitch.HoldRestart
	manager.putSplit = manager.splitTunnel.Apply
	manager.startDiscovery = manager.discovery.Start
	manager.killSwitch.OnChange(manager.emitState)
	splitter.SpareFromFolders(manager.ownPrograms)
	manager.followChosenFolders()
	// On its own goroutine: a write is owed under locks a snapshot may take.
	unsaved := func() { go manager.emitState() }
	manager.rulesWrites.OnFailing = unsaved
	manager.invisibilityWrites.OnFailing = unsaved
	manager.lastSession.writes.OnFailing = unsaved
	wireGuard.AllowedResolvers = manager.allowedResolvers
	// On its own goroutine: the list moves under the locks of the choice.
	manager.killSwitch.OnAllowedDNS(func() { go wireGuard.followExceptions() })
	wireGuard.OnSystemResolvers = manager.killSwitch.PermitResolvers
	wireGuard.OnUplinkOutgrown = manager.restartOutgrown
	wireGuard.TunnelGate = &manager.tunnelGate
	wireGuard.AnswerPermits = manager.killSwitch
	manager.observe(wireGuard, func(handlers handlers) {
		wireGuard.OnState = handlers.state
		wireGuard.OnStatistics = handlers.statistics
		wireGuard.OnError = handlers.failure
		wireGuard.OnAdapterReady = handlers.adapter
		wireGuard.OnBypassPermits = handlers.permits
		wireGuard.OnServerResolved = handlers.resolved
	})
	manager.xray.OnServersAhead = manager.syncDpiNow
	manager.observe(manager.xray, func(handlers handlers) {
		manager.xray.OnState = handlers.state
		manager.xray.OnStatistics = handlers.statistics
		manager.xray.OnError = handlers.failure
		manager.xray.OnAdapterReady = handlers.adapter
		manager.xray.OnBypassPermits = handlers.permits
		manager.xray.OnServerResolved = handlers.resolved
	})
	manager.observe(manager.proxy, func(handlers handlers) {
		manager.proxy.OnState = handlers.state
		manager.proxy.OnStatistics = handlers.statistics
		manager.proxy.OnError = handlers.failure
	})
	manager.proxy.OnClients = func() {
		if manager.current(manager.proxy) {
			manager.emitState()
		}
	}
	return manager, nil
}

// allowedResolvers are the kill switch exceptions, which the DNS guard leaves
// open on the encrypted ports.
func (m *Manager) allowedResolvers() []netip.Addr {
	_, allowed := m.killSwitch.Choice()
	return addrlist.Parse(allowed)
}

// KillSwitchStore is where the mode is written, read by the service and the elevated subcommand.
func KillSwitchStore() (*killswitch.Store, error) {
	data, err := dataroot.Root()
	if err != nil {
		return nil, err
	}
	return killswitch.NewStore(killSwitchStorePath(data)), nil
}

func killSwitchStorePath(data string) string {
	return filepath.Join(data, "killswitch.json")
}

// SetKillSwitch applies the client's mode with or without a tunnel and writes it down.
// A failed write keeps the mode in force, answers [ErrKillSwitchUnsaved] and is owed.
func (m *Manager) SetKillSwitch(mode string, allowedDNS []string, chosen []string) error {
	parsed, known := killswitch.ModeOf(mode)
	if !known {
		return fmt.Errorf("%w: kill switch mode %q", ErrInvalidConfig, mode)
	}
	m.choosingKillSwitch.Lock()
	defer m.choosingKillSwitch.Unlock()
	m.killSwitchUnread = false
	m.policy.Lock()
	// A client that comes back restates the lifted mode, which is no new choice.
	if m.lifted.owes(parsed, allowedDNS) {
		m.killSwitch.SetChosen(chosen)
	} else if !m.chooseOverTrial(parsed, allowedDNS) {
		m.decisions++
		// Another mode chosen with no tunnel up is a decision, the same one restated is not.
		if parsed != killswitch.Strict && parsed != m.killSwitch.Mode() && !m.tunnelRunning() {
			m.letGo()
		}
		m.killSwitch.SetChoice(parsed, allowedDNS, chosen)
		m.lifted.forget()
	}
	m.policy.Unlock()

	saved := m.killSwitchWrites.Put(func() error {
		return m.killSwitchStore.Save(killswitch.Saved{
			Mode:       parsed,
			AllowedDNS: allowedDNS,
			Chosen:     chosen,
		})
	})
	if saved != nil {
		logging.Printf("kill switch: the mode was not written down: %v", saved)
		saved = fmt.Errorf("%w: %w", ErrKillSwitchUnsaved, saved)
	}

	m.emitState()
	return saved
}

// shortestPause: the client never asks for less.
const shortestPause = time.Second

// Pause takes the tunnel down until [until] and raises it then, [openNetwork] lifts the strict mode meanwhile.
// It is refused without a session to return to.
func (m *Manager) Pause(until time.Time, openNetwork bool) error {
	if time.Until(until) <= shortestPause {
		return fmt.Errorf("%w: the pause is over before it began", ErrInvalidConfig)
	}

	armed, err := m.armPause(m.stopCount(), until, openNetwork)
	if err != nil {
		return err
	}

	logging.Printf("pause: the tunnel is down until %s", until.Format(time.TimeOnly))
	// A start or a stop since the arming owns the backend now.
	if m.paused.holds(armed.pause) {
		m.killSwitch.ReleaseHold()
		m.sessionEnds(armed.session, EndPaused, nil)
		m.stopSession(armed.session)
	}
	m.writeSession(armed.saved)
	m.emitState()
	return nil
}

// pauseArmed is what a pause decided: the session to take down, the pause its
// timer ends, and what the session store holds meanwhile.
type pauseArmed struct {
	session int
	pause   uint64
	saved   sessionDecision
}

// armPause checks the session, arms the timer and lifts the mode in one step against a stop.
// Every start decided before it is superseded, since each would end the pause.
func (m *Manager) armPause(token int, until time.Time, openNetwork bool) (pauseArmed, error) {
	m.policy.Lock()
	defer m.policy.Unlock()
	m.mutex.Lock()
	pausable := len(m.config) > 0 && !m.supersededLocked(token) && !m.stopAsked && !m.starting &&
		(m.failed || carrying(m.active))
	if !pausable {
		m.mutex.Unlock()
		return pauseArmed{}, ErrNothingToPause
	}
	m.supersedeLocked()
	m.guarded = false
	// The resume timer does not survive a restart, so the return is given up.
	m.returnWanted = false
	armed := pauseArmed{session: m.sessions, saved: m.decideSessionLocked()}
	m.mutex.Unlock()

	// Armed first, so the disconnect the client hears carries the moment.
	armed.pause = m.paused.arm(until, func(pause uint64) {
		_ = m.resumeFromPause("the pause ended", pause)
	})
	m.decisions++
	// The mode comes off while the tunnel is still up.
	if openNetwork {
		m.liftKillSwitch(killswitch.CauseLiftedForPause)
	}
	return armed, nil
}

func (m *Manager) CancelPause() {
	if m.endPause("the pause was cancelled") {
		m.emitState()
	}
}

// PausedUntil is the moment a pause ends, or the zero time while none runs.
func (m *Manager) PausedUntil() time.Time { return m.paused.deadline() }

func (m *Manager) ResumeNow() error {
	return m.resumeFromPause("the pause was ended by hand", anyPause)
}

// resumeFromPause puts the kill switch back before the tunnel, so no handshake leaves while it is open.
// A stop wins over it, and a return that finds no pause changes nothing.
func (m *Manager) resumeFromPause(because string, pause uint64) error {
	token := m.stopCount()
	if !m.leavePause(token, because, pause) {
		return nil
	}
	m.mutex.Lock()
	m.adapterRetry.forget()
	m.unansweredRetry.forget()
	m.mutex.Unlock()
	return m.resume(token)
}

// leavePause ends [pause] for a return decided under token, or answers false and changes nothing.
func (m *Manager) leavePause(token int, because string, pause uint64) bool {
	m.policy.Lock()
	defer m.policy.Unlock()
	if m.superseded(token) || !m.paused.holds(pause) {
		return false
	}
	m.decisions++
	return m.endPause(because)
}

// resume raises the session a pause took down and owes another pass when the raise failed.
func (m *Manager) resume(token int) error {
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	if len(raw) == 0 {
		m.emitState()
		return nil
	}
	err := m.startUnattended(raw, originResume, token)
	if err != nil {
		logging.Printf("pause: the tunnel did not come back: %v", err)
		m.oweAgain(&m.resumeOwed, token, err, "the end of the pause")
		m.emitState()
	}
	return err
}

// settle ends the pause and puts the kill switch back for a start decided under token.
// It answers whether the start is still the last word.
func (m *Manager) settle(token int, because string) bool {
	m.policy.Lock()
	defer m.policy.Unlock()
	if m.superseded(token) {
		return false
	}
	m.decisions++
	m.endPause(because)
	m.putKillSwitchBack(because)
	return true
}

// endPause stops the timer and restores the borrowed mode, reporting whether a pause was running.
func (m *Manager) endPause(because string) bool {
	if !m.paused.end() {
		return false
	}
	logging.Printf("pause: over, %s", because)
	m.putKillSwitchBack(because)
	return true
}

// liftKillSwitch takes the chosen mode off the guard alone, a reboot finds it in the store.
func (m *Manager) liftKillSwitch(cause killswitch.Cause) {
	if m.endTrial("the network was opened") {
		return
	}
	mode, allowedDNS := m.killSwitch.Choice()
	if mode == killswitch.Off {
		return
	}
	m.lifted.lift(mode, allowedDNS)
	m.killSwitch.Lift(allowedDNS, cause)
	logging.Printf("kill switch: the %s mode is lifted until the next start or stop", mode)
}

func (m *Manager) putKillSwitchBack(because string) {
	lifted, mode, allowedDNS := m.lifted.take()
	if !lifted {
		return
	}
	logging.Printf("kill switch: the %s mode is back, %s", mode, because)
	m.killSwitch.PutBack(mode, allowedDNS)
}

// emitState pushes the current picture when the tunnel itself did not change,
// such as after a kill switch update.
func (m *Manager) emitState() {
	if m.OnChange != nil {
		m.OnChange()
	}
}

// RestoreKillSwitch restores the stored mode before any client can connect.
// A mode that would not read is read again until it does or a client chooses one.
func (m *Manager) RestoreKillSwitch() {
	saved, err := m.killSwitchStore.Load()
	if err != nil {
		logging.Unexpected(logging.ModeUnreadable, "kill switch: %v", err)
		m.killSwitch.RestoreUnread()
		if jsonstore.Unreadable(err) {
			m.choosingKillSwitch.Lock()
			m.killSwitchUnread = true
			m.choosingKillSwitch.Unlock()
			m.reread(m.rereadKillSwitch)
		}
		return
	}
	if saved.Mode != killswitch.Off {
		logging.Printf("kill switch: restoring the %s mode", saved.Mode)
	}
	m.killSwitch.Restore(saved.Mode, saved.AllowedDNS, saved.Chosen)
}

// rereadKillSwitch takes the stored mode as a choice, or into the lift of a pause.
func (m *Manager) rereadKillSwitch() bool {
	m.choosingKillSwitch.Lock()
	defer m.choosingKillSwitch.Unlock()
	if !m.killSwitchUnread {
		return true
	}
	saved, err := m.killSwitchStore.Load()
	if jsonstore.Unreadable(err) {
		return false
	}
	m.killSwitchUnread = false
	if err != nil {
		logging.Unexpected(logging.ModeUnreadable, "kill switch: %v", err)
		return true
	}
	logging.Printf("kill switch: the stored %s mode was read late, restoring it", saved.Mode)
	m.policy.Lock()
	if m.lifted.held() {
		m.lifted.lift(saved.Mode, saved.AllowedDNS)
		m.killSwitch.SetChosen(saved.Chosen)
	} else {
		m.decisions++
		m.killSwitch.SetChoice(saved.Mode, saved.AllowedDNS, saved.Chosen)
	}
	m.policy.Unlock()
	m.emitState()
	return true
}

// killSwitchVerifyEvery is rare because the check enumerates WFP.
// The tick covers where the deletion subscription is absent or a BFE restart ended it.
const killSwitchVerifyEvery = 5 * time.Minute

// killSwitchSettle gathers a run of deletions into one check, killSwitchEventGap spaces the checks.
const (
	killSwitchSettle   = time.Second
	killSwitchEventGap = 10 * time.Second
)

// verifyHeardAt is when a deletion heard at [now] is checked, the last check
// having run at [last].
func verifyHeardAt(now, last time.Time) time.Time {
	at := now.Add(killSwitchSettle)
	if gap := last.Add(killSwitchEventGap); gap.After(at) {
		return gap
	}
	return at
}

// VerifyKillSwitch checks the standing set whenever a filter is deleted from
// outside, and every few minutes, until [Manager.StopKillSwitch].
func (m *Manager) VerifyKillSwitch() {
	stop := make(chan struct{})
	m.mutex.Lock()
	m.verifying = stop
	m.mutex.Unlock()
	go func() {
		defer logging.Recover("verifying the kill switch")
		ticker := time.NewTicker(killSwitchVerifyEvery)
		defer ticker.Stop()
		// No session watches the driver while strict holds the chosen programs alone.
		holds := time.NewTicker(appSplitEvery)
		defer holds.Stop()

		heard := make(chan struct{}, 1)
		hear := func() {
			select {
			case heard <- struct{}{}:
			default:
			}
		}
		watching := m.rewatchKillSwitch(nil, hear)
		defer func() { watching.stop() }()

		var due <-chan time.Time
		var last time.Time
		verify := func() {
			last = time.Now()
			m.killSwitch.Verify()
			restandFilters()
		}
		for {
			select {
			case <-stop:
				return
			case <-heard:
				if due == nil {
					due = time.After(time.Until(verifyHeardAt(time.Now(), last)))
				}
			case <-due:
				due = nil
				verify()
			case <-ticker.C:
				verify()
				watching = m.rewatchKillSwitch(watching, hear)
			case <-holds.C:
				m.killSwitch.VerifyHold()
			}
		}
	}()
}

// killSwitchWatch is the subscription standing, and whether its refusal was
// already logged.
type killSwitchWatch struct {
	stop    func()
	refused bool
}

// rewatchKillSwitch replaces [previous] with a new subscription: nothing says
// that one still hears, since a BFE restart ends it silently.
func (m *Manager) rewatchKillSwitch(previous *killSwitchWatch, changed func()) *killSwitchWatch {
	refused := false
	if previous != nil {
		previous.stop()
		refused = previous.refused
	}
	stop, err := m.watchKillSwitch(changed)
	if err != nil {
		if !refused {
			logging.Printf("kill switch: deleted filters are not heard, checking every %s alone: %v",
				killSwitchVerifyEvery, err)
		}
		return &killSwitchWatch{stop: func() {}, refused: true}
	}
	if refused {
		logging.Printf("kill switch: deleted filters are heard again")
	}
	return &killSwitchWatch{stop: stop}
}

// StopKillSwitch is the service going away, not the mode turning off: strict
// filters stay.
func (m *Manager) StopKillSwitch() {
	m.mutex.Lock()
	if m.verifying != nil {
		close(m.verifying)
		m.verifying = nil
	}
	m.mutex.Unlock()
	m.trial.end()
	m.killSwitch.Stop()
	killswitch.SettleGuests()
}

func (m *Manager) ReleaseNameRouting() { m.wireGuard.stopNameRouting() }

// noteTunnelState may see no adapter yet: strict blocks everything meanwhile, soft
// waits, and [Manager.noteAdapter] completes it.
func (m *Manager) noteTunnelState(source backend, state State) {
	m.mutex.Lock()
	if state != StateDisconnected {
		m.released = nil
	}
	if state == StateConnected {
		m.adapterRetry.forget()
		m.unansweredRetry.forget()
	}
	m.silence.noted(state)
	m.history.noted(m.sessions, state, time.Now())
	proxied := source == backend(m.proxy)
	if state == StateConnected && !proxied {
		m.guardLocked()
	}
	// Under the mutex, so whatever calls the restart off lets go of the hold after it.
	if state == StateDisconnected && !proxied && (m.guarded || m.returningLocked()) {
		m.holdRestart()
	}
	m.mutex.Unlock()
	// A proxy session holds no interface for the filters or the driver.
	if proxied {
		switch state {
		case StateConnected:
			m.letGo()
		case StateDisconnected:
			m.releaseWaiters()
		}
		return
	}
	switch state {
	case StateConnected, StateReconnecting:
		m.killSwitch.TunnelUp(m.killSwitchStateOf(source))
	case StateDisconnected:
		m.killSwitch.TunnelDown()
		m.invisibility.SessionDown()
		m.releaseAppBlock(source)
		m.releaseDiscovery()
		m.releaseWaiters()
	}
	m.noteSplitTunnel(source, state)

	// Reconnecting means three minutes without a handshake, the pacing keeps a gone server from looping.
	if state == StateReconnecting && m.reconnectWanted() && m.restart("handshakes stopped", true) {
		m.mutex.Lock()
		m.silence.restarted()
		m.mutex.Unlock()
	}
}

// returningLocked answers whether the session going down is to be raised again.
func (m *Manager) returningLocked() bool {
	return (m.restarting && !m.supersededLocked(m.restartToken)) ||
		(m.origin == originRestart && !m.supersededLocked(m.originToken))
}

// noteAdapter is the second half of a tunnel coming up: the kill switch permits the
// interface and the split tunnel driver gets its addresses.
func (m *Manager) noteAdapter(source backend, bypass []netip.Prefix) {
	if !m.current(source) {
		m.joiningAdapter(source, bypass)
		return
	}
	m.killSwitch.PermitNetworks(bypass)
	m.killSwitch.TunnelUp(m.killSwitchStateOf(source))
	if luid := source.adapterLUID(); luid != 0 {
		m.sessionReached(source, ReachedInterface)
		m.mutex.Lock()
		raw := m.config
		m.mutex.Unlock()
		m.invisibility.SessionUp(luid, sessionLocalNetworks(raw))
		m.applyAppBlock(source)
		m.guardDiscoveryBeside(source, luid)
	}
	// Nothing about the tunnel changed, so only this reports the filters.
	m.emitState()

	if session, ok := m.sessionOf(source); ok {
		if err := m.applyAppSplit(source, session); err != nil {
			m.failSplitTunnel(err, session)
		}
	}
	if luid := source.adapterLUID(); luid != 0 {
		if err := route.DisableNetBIOS(luid); err != nil {
			logging.Printf("the tunnel adapter keeps NetBIOS on: %v", err)
		}
	}
}

type handlers struct {
	state      func(Snapshot)
	statistics func(Statistics)
	failure    func(error)
	adapter    func(luid uint64, bypass []netip.Prefix)
	permits    func(bypass []netip.Prefix)
	resolved   func()
}

// observe drops events from a backend that is no longer current.
func (m *Manager) observe(source backend, install func(handlers)) {
	install(handlers{
		state: func(snapshot Snapshot) {
			if m.joiningSaid(source, snapshot.State) || !m.current(source) {
				return
			}
			m.noteTunnelState(source, snapshot.State)
			m.KickDpi()
			if m.OnChange != nil {
				m.OnChange()
			}
		},
		statistics: func(statistics Statistics) {
			if m.OnStatistics == nil {
				return
			}
			m.mutex.Lock()
			current, sessions := m.active == source, m.sessions
			m.mutex.Unlock()
			if !current {
				return
			}
			if statistics.Sampled.IsZero() {
				statistics.Sampled = time.Now()
			}
			statistics.InterfaceSizes = m.interfaceSizes(source.adapterLUID())
			statistics.Names = source.resolverCounts()
			if carried, taken := m.carry(source, sessions, statistics); taken {
				m.OnStatistics(carried)
			}
		},
		failure: func(err error) { m.noteFailure(source, err) },
		adapter: func(_ uint64, bypass []netip.Prefix) {
			m.noteAdapter(source, bypass)
		},
		permits: func(bypass []netip.Prefix) {
			if m.current(source) {
				m.killSwitch.PermitNetworks(bypass)
			}
		},
		resolved: func() { m.sessionReached(source, ReachedServer) },
	})
}

// startOrigin is who raised a session: someone there to see it fail, or the service
// alone.
type startOrigin int

const (
	originAsked startOrigin = iota
	originRule
	originReturn
	originRestart
	originResume
)

// byHand answers whether a person asked for the session just now, or ended its pause.
func (o startOrigin) byHand() bool { return o == originAsked || o == originResume }

func (m *Manager) noteFailure(source backend, err error) {
	if m.joiningSaid(source, StateDisconnected) || !m.current(source) {
		return
	}
	m.mutex.Lock()
	m.failed = true
	origin, token, session := m.origin, m.originToken, m.sessions
	broke := m.history.carried(session)
	m.history.cause(session, EndFailed, err)
	m.mutex.Unlock()
	if origin != originRestart {
		m.startCameToNothing()
	}
	if m.OnError != nil {
		m.OnError(err)
	}
	switch {
	case broke && m.raiseBroken(session, err):
	case origin == originRestart:
		m.oweRestart(token, err)
	case origin != originAsked && errors.Is(err, ErrAdapterFailed):
		m.retryRefusedAdapter(origin)
	case m.owedOf(origin) != nil && errors.Is(err, ErrHandshakeTimeout):
		m.retryUnanswered(origin)
	case m.owedOf(origin) != nil && errors.Is(err, ErrServerUnresolved):
		m.oweAgain(m.owedOf(origin), token, err, "an unattended start")
	}
}

func (m *Manager) Start(raw []byte) error {
	_, err := m.StartOrdered(raw, Order{})
	return err
}

// Order places a command among the others of one client, whichever connection carried it.
// The zero Order is placed nowhere.
type Order struct {
	Client string
	Seq    uint64
}

// ErrOvertaken is a start whose client had stopped after sending it: the stop
// went on another connection and arrived first.
var ErrOvertaken = errors.New("a later stop of the same client overtook the start")

// StartOrdered is [Manager.Start] for a start [order] places, one its client stopped after is not made.
// It answers where the start stands among those let through, zero for one a stop overtook.
func (m *Manager) StartOrdered(raw []byte, order Order) (accepted int, err error) {
	m.ordering.Lock()
	m.mutex.Lock()
	if order.Client != "" && order.Seq < m.stoppedAt[order.Client] {
		m.mutex.Unlock()
		m.ordering.Unlock()
		return 0, ErrOvertaken
	}
	noteOrder(&m.startedAt, order)
	token := m.askedTokenLocked()
	m.silence.forget()
	m.downForPortal = false
	m.portalReturn++
	m.portalReturning = 0
	m.mutex.Unlock()
	m.ordering.Unlock()
	accepted, err = m.startAccepting(raw, originAsked, token)
	if err != nil {
		m.startCameToNothing()
	}
	return accepted, err
}

// askedTokenLocked is the token a start asked for now carries.
// It supersedes a released start or a sign-in return that has not claimed yet.
func (m *Manager) askedTokenLocked() int {
	if m.releasing != nil || m.portalClaiming {
		m.supersedeLocked()
	}
	return m.intent
}

// StopOrdered makes [stop] and notes [order], so a start its client sent earlier and that arrives later is not made.
// A stop that arrives after a later command of its client is not made, and the answer is false.
func (m *Manager) StopOrdered(order Order, stop func()) bool {
	m.ordering.Lock()
	defer m.ordering.Unlock()
	m.mutex.Lock()
	overtaken := order.Client != "" && order.Seq < max(m.startedAt[order.Client], m.stoppedAt[order.Client])
	if !overtaken {
		noteOrder(&m.stoppedAt, order)
	}
	m.mutex.Unlock()
	if overtaken {
		return false
	}
	stop()
	return true
}

func noteOrder(last *map[string]uint64, order Order) {
	if order.Client == "" {
		return
	}
	if *last == nil {
		*last = map[string]uint64{}
	}
	(*last)[order.Client] = max((*last)[order.Client], order.Seq)
}

// stopCount is the token a start decided now carries: a stop after it
// supersedes the start, wherever the start has got to.
func (m *Manager) stopCount() int {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.intent
}

// supersedeLocked moves [intent] on, calling off whatever the one before
// still resolves.
func (m *Manager) supersedeLocked() {
	m.intent++
	m.releasing, m.released = nil, nil
	m.portalClaiming = false
	m.portalReturning = 0
	if m.endIntent != nil {
		m.endIntent()
		m.intentEnded, m.endIntent = nil, nil
	}
}

func (m *Manager) intentContext(token int) context.Context {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.supersededLocked(token) {
		ended, cancel := context.WithCancel(context.Background())
		cancel()
		return ended
	}
	if m.intentEnded == nil {
		m.intentEnded, m.endIntent = context.WithCancel(context.Background())
	}
	return m.intentEnded
}

// supersededLocked answers whether a start decided under [token] may no longer
// change anything: a stop came after it, or the service is going away.
func (m *Manager) supersededLocked(token int) bool {
	return m.closed || m.intent != token
}

func (m *Manager) superseded(token int) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.supersededLocked(token)
}

// ErrShuttingDown refuses a change that arrives once the service is going away.
var ErrShuttingDown = errors.New("the service is shutting down")

// Admit lets one change in, or refuses it once [Manager.Close] has begun.
func (m *Manager) Admit() (release func(), err error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.closed {
		return nil, ErrShuttingDown
	}
	m.admitted.Add(1)
	return m.admitted.Done, nil
}

// Close supersedes every start under way, refuses every later change and waits for those let in.
// Unlike [Manager.Stop] it keeps the return on disk for the next run.
func (m *Manager) Close() {
	m.mutex.Lock()
	m.closed = true
	m.supersedeLocked()
	m.mutex.Unlock()
	m.admitted.Wait()
	// A stop's clear left owed would raise the session again on the next run.
	for _, writes := range []*jsonstore.OwedWrite{&m.rulesWrites, &m.invisibilityWrites, &m.lastSession.writes, &m.killSwitchWrites} {
		if err := writes.Settle(); err != nil {
			logging.Printf("%s: still not written down as the service closes: %v", writes.What, err)
		}
	}
}

// start raises what the service holds itself, a config that may be of the network before this one.
func (m *Manager) start(raw []byte, origin startOrigin, token int) error {
	accepted, err := m.startAccepting(raw, origin, token)
	if accepted != 0 {
		m.judgeServerOf(token)
	}
	return err
}

// startAccepting is [Manager.start] answering where the start stands among
// those let through, zero for one a stop superseded first.
func (m *Manager) startAccepting(raw []byte, origin startOrigin, token int) (int, error) {
	release, err := m.Admit()
	if err != nil {
		return 0, err
	}
	defer release()
	// A route laid now could be the very one the leftover set takes back.
	m.AwaitCleared()
	m.awaitStopping()
	// Starting ends the pause, and the kill switch goes back before the tunnel is up.
	if !m.settle(token, "a tunnel was started") {
		return 0, nil
	}

	launch := raw
	raw = withoutAnsweringAddress(raw)
	if origin != originAsked {
		launch = raw
	}
	terms, err := startTermsOf(raw)
	if err != nil {
		return 0, err
	}
	if _, _, err := zapret.PlanFrom(raw); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}

	chosen, err := m.chooseBackend(terms.protocol, terms.proxy)
	if err != nil {
		return 0, err
	}
	m.mutex.Lock()
	superseded := m.supersededLocked(token)
	if !superseded {
		m.stopAsked = false
	}
	m.mutex.Unlock()
	if superseded {
		return 0, nil
	}
	if m.holdForNetwork(terms, origin, token) {
		m.mutex.Lock()
		defer m.mutex.Unlock()
		accepted := m.acceptLocked(token)
		if accepted != 0 && origin.byHand() {
			m.proxy.forgetGuests()
		}
		return accepted, nil
	}

	claim, err := m.beginStart(chosen, terms, origin, token)
	if errors.Is(err, errSuperseded) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// After the checks: a refused start keeps the guests of the session still up.
	if origin.byHand() {
		m.proxy.forgetGuests()
	}
	if claim.released {
		m.emitState()
	}
	ctx := m.intentContext(token)
	err = chosen.Start(ctx, launch)
	m.endStart(err == nil, claim)
	if err != nil {
		m.startRefused(claim.session, err, ctx.Err() != nil)
		if ctx.Err() != nil {
			// A stop came first: the failure is its doing, not the config's.
			return 0, nil
		}
		return 0, err
	}
	accepted := m.commitStart(terms, token, claim.session)
	if accepted != 0 {
		m.rememberSession()
	}
	return accepted, nil
}

// acceptLocked counts a start decided under [token] let through, or answers
// zero for one a stop superseded.
func (m *Manager) acceptLocked(token int) int {
	if m.supersededLocked(token) {
		return 0
	}
	m.accepts++
	return m.accepts
}

// commitStart settles a start whose tunnel came up.
// A stop that superseded it meanwhile takes down its session and zero is answered.
func (m *Manager) commitStart(terms startTerms, token, session int) (accepted int) {
	m.mutex.Lock()
	accepted = m.acceptLocked(token)
	if accepted == 0 {
		m.mutex.Unlock()
		m.stopSession(session)
		return 0
	}
	m.returnWanted = terms.returns
	m.replaceReturnLocked(m.origin)
	// A tunnel that went up answers whatever a rule was holding.
	m.rules.Started()
	m.mutex.Unlock()
	return accepted
}

// errSuperseded refuses a claim a stop has overtaken since the start was decided.
var errSuperseded = errors.New("a stop superseded the start")

// startClaim is the session a start claimed and what it replaced, which a
// failed start puts back.
type startClaim struct {
	session        int
	previous       backend
	previousConfig []byte

	// released is a start that waited for a network, which the client still reads as waiting.
	released bool
}

// beginStart claims the start and makes the backend active under the mutex.
// A session still up on either engine refuses it, or the claim would disown a running session.
func (m *Manager) beginStart(chosen backend, terms startTerms, origin startOrigin, token int) (startClaim, error) {
	m.switching.Lock()
	defer m.switching.Unlock()
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if m.supersededLocked(token) {
		return startClaim{}, errSuperseded
	}
	// A raise Connect alone decided is called off once the client took Connect back.
	if origin == originRule && m.raisingByRule && !m.rules.Raising() {
		return startClaim{}, errSuperseded
	}
	if _, revised := m.revisedLocked(terms.raw, token); revised {
		return startClaim{}, errReleaseRevised
	}
	if m.starting {
		return startClaim{}, ErrAlreadyRunning
	}
	previous := m.active
	if previous != nil && previous.Snapshot().State != StateDisconnected ||
		carrying(chosen) || chosen.Snapshot().State == StateDisconnecting {
		return startClaim{}, ErrAlreadyRunning
	}
	claim := startClaim{previous: previous, previousConfig: m.config, released: m.released != nil}
	m.starting = true
	m.releasing = nil
	m.portalClaiming = false
	m.downForPortal = false
	m.failed = false
	m.restartOwed = owedStart{}
	m.resumeOwed = owedStart{}
	m.origin = origin
	m.originToken = token
	m.active = chosen
	m.config = terms.raw
	m.identity = terms.identity
	m.sessions++
	claim.session = m.sessions
	m.history.begin(claim.session, terms.identity.of, time.Now())
	if m.released != nil && m.released.token == token && !m.released.since.IsZero() {
		m.history.waited(claim.session, m.released.since)
	}
	m.carried = carriedSession{}
	m.lastStatistics = Statistics{}
	return claim, nil
}

// endStart releases the claim and, on failure, restores the previous config, so
// nothing later acts on a config the tunnel refused.
func (m *Manager) endStart(started bool, claim startClaim) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	m.starting = false
	if started {
		m.released = nil
		return
	}
	m.active = claim.previous
	m.config = claim.previousConfig
	m.identity = identityMemo{}
}

// carrying answers whether there is a session to pause: up, recovering, or
// waiting for a first answer that behind a captive portal never comes.
func carrying(active backend) bool {
	if active == nil {
		return false
	}
	switch active.Snapshot().State {
	case StateConnecting, StateConnected, StateReconnecting:
		return true
	default:
		return false
	}
}

// settled answers whether [active] got as far as carrying and has not gone down since.
func settled(active backend) bool {
	if active == nil {
		return false
	}
	state := active.Snapshot().State
	return state == StateConnected || state == StateReconnecting
}

// Unsaved document names, as [Snapshot.Unsaved] carries them.
const (
	UnsavedNetworkRules = "networkRules"
	UnsavedInvisibility = "invisibility"
	UnsavedSession      = "session"
)

func (m *Manager) unsaved() []string {
	return m.documentsWhere((*jsonstore.OwedWrite).Failing)
}

// unforgotten is the documents a forget left behind, each still owed.
func (m *Manager) unforgotten() []string {
	return m.documentsWhere((*jsonstore.OwedWrite).Owed)
}

func (m *Manager) documentsWhere(lagging func(*jsonstore.OwedWrite) bool) []string {
	var names []string
	for _, document := range []struct {
		name   string
		writes *jsonstore.OwedWrite
	}{
		{UnsavedNetworkRules, &m.rulesWrites},
		{UnsavedInvisibility, &m.invisibilityWrites},
		{UnsavedSession, &m.lastSession.writes},
	} {
		if lagging(document.writes) {
			names = append(names, document.name)
		}
	}
	return names
}

// Egress is how the service's own unbound sockets leave now.
func (m *Manager) Egress() killswitch.Egress { return m.killSwitch.Egress() }

func (m *Manager) OnEgress(heard func()) { m.killSwitch.OnEgress(heard) }

// ErrForgetUnsaved is a forget whose documents are not all cleared on disk.
var ErrForgetUnsaved = errors.New("what the service keeps was not all cleared")

// Forget drops what the service keeps for a client that reset itself: the tunnel, the rules,
// the stored session, the invisibility wish and the kill switch mode. A failed write stays owed.
func (m *Manager) Forget() error {
	m.Stop(false)
	m.mutex.Lock()
	m.dropConfigLocked()
	m.mutex.Unlock()
	m.SetNetworkRules(netrules.Rules{})
	m.SetInvisibility(false)
	m.EndKillSwitchTrial()
	killSwitch := m.SetKillSwitch(string(killswitch.Off), nil, nil)
	var documents error
	if owed := m.unforgotten(); len(owed) > 0 {
		documents = fmt.Errorf("%w: %s", ErrForgetUnsaved, strings.Join(owed, ", "))
	}
	return errors.Join(killSwitch, documents)
}

// Stop is the stop somebody asked for: it ends a pause, gives up the return across restarts
// and lets the rules hold the tunnel off in this network. [openNetwork] lifts the strict mode.
func (m *Manager) Stop(openNetwork bool) {
	m.stop(openNetwork, true, EndStopped)
}

// StopInterim is a stop a client makes for its own errand, not counted among [Snapshot.Stops].
func (m *Manager) StopInterim() {
	m.stop(false, false, EndLowered)
}

// StopForSwitch is the stop before a start into another server, the kill switch holds closed meanwhile.
func (m *Manager) StopForSwitch() {
	m.killSwitch.HoldClosed(switchHold)
	m.stop(false, false, EndSwitched)
}

// switchHold outlasts the client's own deadline for the start that follows.
const switchHold = 90 * time.Second

func (m *Manager) stop(openNetwork, asked bool, end SessionEnd) {
	m.currentSessionEnds(end)
	decided := m.decideStop(openNetwork, asked, end)
	// After the decision, or a session going down meanwhile would be held for a restart.
	if end != EndSwitched {
		m.startCameToNothing()
	}
	m.finishStop(decided)
}

type stopDecided struct {
	openNetwork bool
	decisions   int
	session     int
	dropped     bool
}

// decideStop is the stop's word, said in one step against every start and stop.
func (m *Manager) decideStop(openNetwork, asked bool, end SessionEnd) stopDecided {
	m.policy.Lock()
	defer m.policy.Unlock()
	m.decisions++
	m.endPause("the tunnel was stopped")
	m.putKillSwitchBack("the tunnel was stopped")
	m.mutex.Lock()
	defer m.mutex.Unlock()
	// An errand of the client opens the network only from under a session still up.
	if asked || end == EndLowered && settled(m.active) {
		m.guarded = false
	}
	decided := stopDecided{openNetwork: openNetwork, decisions: m.decisions, dropped: m.held != nil}
	decided.session = m.lowerLocked()
	m.dropServerSwitchLocked()
	m.failed = false
	m.stopAsked = true
	if asked {
		m.stops++
	}
	m.downForPortal = false
	m.silence.forget()
	m.returnWanted = false
	m.rules.Stopped(m.network.Fingerprint)
	m.pacing.forget()
	return decided
}

// finishStop takes down the session the stop was decided over, and no later one.
func (m *Manager) finishStop(decided stopDecided) {
	m.stopSession(decided.session)
	m.rememberSession()
	if decided.openNetwork {
		m.policy.Lock()
		if m.decisions == decided.decisions {
			m.liftKillSwitch(killswitch.CauseLiftedForStop)
		}
		m.policy.Unlock()
	}
	// Emitted with nothing up too, a client waiting to raise the session learns of the stop.
	m.emitState()
}

// lowerLocked supersedes every start decided so far, a held one too, and
// answers the session to take down.
func (m *Manager) lowerLocked() int {
	if m.downForPortal {
		m.history.cause(m.sessions, EndPortal, nil)
	}
	m.supersedeLocked()
	m.held = nil
	m.proxy.forgetGuests()
	return m.sessions
}

// lowerUnasked takes the session down for a rule or a sign-in page: unlike a
// stop by hand it keeps the return and what the rules remember of a hand.
func (m *Manager) lowerUnasked() {
	m.mutex.Lock()
	m.history.cause(m.sessions, EndRule, nil)
	session := m.lowerLocked()
	m.guarded = false
	m.downForPortal = false
	m.mutex.Unlock()
	m.killSwitch.ReleaseHold()
	m.stopSession(session)
}

// StopForShutdown takes the tunnel down as the service goes away, keeping the
// intent on disk so a reboot or a crash restart raises the session again.
func (m *Manager) StopForShutdown() {
	m.currentSessionEnds(EndShutdown)
	m.stopTunnel()
}

// SetPortHopping changes a live session's hopping and the session's config with it.
func (m *Manager) SetPortHopping(plan wgextras.HopPlan) {
	// A live change in flight would find the config moved under it.
	m.reconfiguring.Lock()
	defer m.reconfiguring.Unlock()
	if active, _ := m.rewriteConfig(func(raw []byte) []byte { return withHopPlan(raw, plan) }); active != nil {
		active.setHopPlan(plan)
	}
}

// SetTrafficCover changes what a live session sends when idle, and the
// session's config with it, as [Manager.SetPortHopping] does.
func (m *Manager) SetTrafficCover(cover TrafficCover) {
	m.reconfiguring.Lock()
	defer m.reconfiguring.Unlock()
	active, raw := m.rewriteConfig(func(raw []byte) []byte { return withTrafficCover(raw, cover) })
	if active != nil {
		active.setCoverPlan(TrafficCoverFrom(raw))
	}
}

// rewriteConfig replaces the session's config, and a waiting start's copy of it,
// with what [rewrite] makes of it, nil for leaving it as it is, and answers the
// live backend the change goes on to and the config it runs.
func (m *Manager) rewriteConfig(rewrite func([]byte) []byte) (backend, []byte) {
	m.mutex.Lock()
	active := m.active
	raw := rewrite(m.config)
	changed := raw != nil
	if changed {
		m.reviseWaitingLocked(m.config, raw)
		m.config = raw
	}
	config := m.config
	m.mutex.Unlock()
	if changed {
		m.rememberSession()
	}
	return active, config
}

// ExplainRoute asks the engine of the live session, with a [program] the answer also covers its flows.
// It asks once more when the session changed under the question.
func (m *Manager) ExplainRoute(name string, addresses []netip.Addr, program string) (RouteAnswer, error) {
	for range 2 {
		session := m.sessionNow()
		answer, err := m.explainRouteIn(session, name, addresses, program)
		if m.stillIs(session) {
			return answer, err
		}
	}
	return RouteAnswer{}, ErrNoRouteAnswer
}

func (m *Manager) explainRouteIn(session sessionRead, name string, addresses []netip.Addr, program string) (RouteAnswer, error) {
	if session.active == nil {
		return RouteAnswer{}, ErrNoRouteAnswer
	}
	answer, err := session.active.explainRoute(name, addresses)
	if err != nil {
		return answer, err
	}
	answer.ChosenInTunnel = m.identityMemoOf(session.config).chosenInTunnel
	if program != "" {
		document, _ := jsondoc.Decode(session.config)
		app := appAnswerOf(document, m.ownPrograms, m.appListsInForce(), program, answer.Engine, session.active.adapterLUID() != 0, time.Now())
		answer.App = &app
	}
	return answer, nil
}

// sessionRead is what one session is told by, read under one lock.
type sessionRead struct {
	active backend
	config []byte
	number int
	coming State
}

func (m *Manager) sessionNow() sessionRead {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.sessionNowLocked()
}

func (m *Manager) sessionNowLocked() sessionRead {
	return sessionRead{active: m.active, config: m.config, number: m.sessions, coming: m.comingLocked()}
}

func (m *Manager) stillIs(session sessionRead) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.active == session.active && m.sessions == session.number && bytes.Equal(m.config, session.config)
}

func (m *Manager) stopTunnel() {
	m.mutex.Lock()
	joined, active := m.joining, m.active
	m.mutex.Unlock()
	stopBoth(joined, active)
}

// stopSession takes down [session] and the engine raised beside it to take it
// over, unless a later start claimed the backends since.
func (m *Manager) stopSession(session int) {
	m.switching.Lock()
	defer m.switching.Unlock()
	m.mutex.Lock()
	current := m.sessions == session
	joined, active := m.joining, m.active
	m.mutex.Unlock()
	if current {
		stopBoth(joined, active)
	}
}

func stopBoth(joined *joining, active backend) {
	if joined != nil {
		joined.source.Stop()
	}
	if active != nil {
		active.Stop()
	}
}

// Snapshot is read again once when the session changed under the reading.
func (m *Manager) Snapshot() Snapshot {
	foreign, _ := m.foreignTunnels()
	var snapshot Snapshot
	for range 2 {
		session := m.sessionNow()
		snapshot = m.sessionSnapshot(session.active, session.coming)
		m.stamp(&snapshot, session.config, foreign)
		if m.stillIs(session) {
			break
		}
	}
	return snapshot
}

// sessionSnapshot is the session as the status and the diagnostics both tell it:
// a start its engine does not show yet is [coming], and the age runs across engine handovers.
func (m *Manager) sessionSnapshot(active backend, coming State) Snapshot {
	snapshot := Snapshot{State: StateDisconnected}
	if active != nil {
		snapshot = active.Snapshot()
		if snapshot.State != StateDisconnected {
			snapshot.Entry = active.serverEndpoint()
		}
	}
	if snapshot.State == StateDisconnected {
		snapshot.State = coming
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if !m.carried.started.IsZero() && snapshot.State == StateConnected {
		snapshot.ConnectedFor = time.Since(m.carried.started)
	}
	return snapshot
}

// comingLocked is a start that waits for a network, or was let out by one, in the words of a
// state. It is read before the engine's own, which takes over from it.
func (m *Manager) comingLocked() State {
	switch {
	case m.held != nil:
		return StateWaiting
	case m.released == nil:
		return StateDisconnected
	case m.starting:
		return StateConnecting
	default:
		return StateWaiting
	}
}

// stamp fills in what only the manager knows.
func (m *Manager) stamp(snapshot *Snapshot, raw []byte, foreign []route.Capture) {
	snapshot.KillSwitch = m.killSwitch.State()
	snapshot.KillSwitchShortfall = m.killSwitch.Shortfall()
	snapshot.KillSwitchPrograms = m.killSwitch.Programs()
	snapshot.Invisibility = m.invisibility.State()
	snapshot.AppBlock = m.appBlock.State()
	if named, asked, short := m.appBlock.Shortfall(); short {
		snapshot.AppBlockNamed, snapshot.AppBlockAsked = named, asked
	}
	snapshot.PauseLeft = m.paused.left()
	snapshot.KillSwitchLifted = m.lifted.held()
	snapshot.KillSwitchTrialLeft = m.trial.left()
	snapshot.NetworkHeld = m.killSwitch.Held()
	snapshot.Unsaved = m.unsaved()
	snapshot.CurrentNetwork = m.CurrentNetwork()
	snapshot.Network = m.readReachability(m.ownAdapter())
	m.mutex.Lock()
	m.reachability = snapshot.Network
	snapshot.StopAsked = m.stopAsked && snapshot.State == StateDisconnected
	if snapshot.State == StateDisconnected || snapshot.State == StateWaiting {
		snapshot.RetryLeft, snapshot.RetryWait = m.nextTryLocked(time.Now())
	}
	snapshot.Stops = m.stops
	snapshot.Unanswered = m.silence.unanswered &&
		(snapshot.State == StateConnected || snapshot.State == StateReconnecting)
	m.mutex.Unlock()
	// A pause keeps the config but is disconnected to everyone, this included.
	if snapshot.State != StateDisconnected {
		snapshot.Session = m.sessionIdentity(raw)
	}
	snapshot.DownByRule = m.rules.DownByRule()
	m.mutex.Lock()
	snapshot.DownForPortal = m.downForPortal
	m.mutex.Unlock()
	snapshot.ForeignTunnels = foreign
	snapshot.DpiEngine = m.dpiState()
}

// Diagnostics is everything about the session only this process knows, gathered at
// once so a snapshot is consistent. It carries no path, key or server address.
type Diagnostics struct {
	Snapshot   Snapshot
	KillSwitch killswitch.Report

	Invisibility killswitch.InvisibilityReport
	Protocol     string

	// AdapterLUID is the tunnel interface, zero while there is none.
	AdapterLUID uint64

	// Resolvers is one address long under an encrypted Transport.
	Resolvers []string
	Transport string

	// The names the observing resolver answered and the routes it is holding.
	Names dnsroute.Activity

	Handshakes HandshakeHistory

	// Sessions are the last ones this process held, oldest first.
	Sessions []SessionRecord

	// RoutesLeft counts routes past the tunnel this service laid and could not take back yet.
	RoutesLeft int

	SplitTunnel splittunnel.Status

	// SplitMode is "off", "include" or "exclude".
	SplitMode string
	// Chosen counts programs named, Tracked those the driver carries.
	Chosen  int
	Tracked int

	// AppBlock is nil while no set of the app block stands.
	AppBlock *killswitch.AppBlockReport

	// Unsettled is a report the session changed under twice, its parts may describe two sessions.
	Unsettled bool
}

// Diagnostics gathers again once when the session changed under the gathering.
func (m *Manager) Diagnostics() Diagnostics {
	report, settled := m.diagnosticsOnce()
	if !settled {
		report, settled = m.diagnosticsOnce()
	}
	report.Unsettled = !settled
	return report
}

func (m *Manager) diagnosticsOnce() (Diagnostics, bool) {
	m.mutex.Lock()
	session := m.sessionNowLocked()
	sessions := m.history.list(time.Now())
	m.mutex.Unlock()

	report := m.diagnosticsOf(session.active, session.coming, session.config, sessions)
	return report, m.stillIs(session)
}

func (m *Manager) diagnosticsOf(active backend, coming State, raw []byte, sessions []SessionRecord) Diagnostics {

	report := Diagnostics{
		Sessions:     sessions,
		KillSwitch:   m.killSwitch.Report(),
		Invisibility: m.invisibility.Report(),
		SplitTunnel:  m.splitTunnel.Status(),
		RoutesLeft:   m.wireGuard.routesLeft() + m.xray.routesLeft(),
	}
	report.Snapshot = m.sessionSnapshot(active, coming)
	if active != nil {
		report.AdapterLUID = active.adapterLUID()
		report.Names = active.resolverActivity()
		report.Handshakes = active.handshakeHistory()
	}
	if block, held := m.appBlock.Report(); held {
		report.AppBlock = &block
	}
	report.Snapshot.KillSwitch = report.KillSwitch.State
	report.Snapshot.KillSwitchShortfall = report.KillSwitch.Shortfall

	// One parse for every field below.
	document, ok := jsondoc.Decode(raw)
	if !ok {
		report.SplitMode = "off"
		return report
	}
	report.Protocol = field(document, "protocol")
	split := appSplitOf(document)
	report.SplitMode = split.Mode
	report.Chosen = len(split.Paths)
	report.Tracked = len(m.splitTunnel.Tracked(split.Paths))
	report.Resolvers = sessionResolversOf(document)
	report.Transport = sessionTransportOf(document)
	return report
}

// Reset clears what an earlier run left: an AmneziaWG tunnel service and the
// driver's configuration.
func (m *Manager) Reset() {
	m.wireGuard.Reset()
	m.xray.Reset()
	m.splitTunnel.Reset()
	m.appBlock.Sweep()
	m.forgetOldNetworks()
}

// forgetOldNetworks runs while no adapter of ours is up, and only until it has once succeeded.
// A second pass would take the live network and the category chosen for it.
func (m *Manager) forgetOldNetworks() {
	if m.forgetNetworks == nil {
		return
	}
	if _, err := os.Stat(m.networksForgotten); err == nil {
		return
	}
	forgotten, err := m.forgetNetworks()
	if err != nil {
		logging.Printf("networks: the tunnel's earlier networks were not all forgotten: %v", err)
		return
	}
	logging.Printf("networks: %d earlier networks of the tunnel forgotten", forgotten)
	if err := os.WriteFile(m.networksForgotten, nil, 0o600); err != nil {
		logging.Printf("networks: the cleanup was not recorded and runs again: %v", err)
	}
}

// ResetThen runs [Manager.Reset] and then [next] in the background, a start waits for both.
// It is called once, before any client can start a tunnel.
func (m *Manager) ResetThen(next func()) {
	cleared := make(chan struct{})
	m.cleared = cleared
	go func() {
		defer close(cleared)
		defer logging.Recover("taking back what an earlier run left")
		m.Reset()
		next()
	}()
}

func (m *Manager) AwaitCleared() {
	if m.cleared != nil {
		<-m.cleared
	}
}

func (m *Manager) ReleaseSplitTunnel() { m.splitTunnel.Release() }

func (m *Manager) SplitTunnelStatus() splittunnel.Status {
	return m.splitTunnel.Status()
}

// InstallSplitTunnel puts a kernel driver on the machine, only when asked.
func (m *Manager) InstallSplitTunnel() error {
	m.AwaitCleared()
	return m.splitTunnel.Install()
}

// TakeSplitDriver stops the original client's service for its driver, only when asked.
func (m *Manager) TakeSplitDriver(manual bool) error {
	m.AwaitCleared()
	return m.splitTunnel.TakeFromOriginal(manual)
}

func (m *Manager) ReturnSplitDriver() error {
	m.AwaitCleared()
	return m.splitTunnel.GiveBackToOriginal()
}

func (m *Manager) SplitUnreached() []route.Interface {
	var luid uint64
	if active := m.activeBackend(); active != nil {
		luid = active.adapterLUID()
	}
	physical, err := route.PhysicalInterface(luid)
	if err != nil {
		return nil
	}
	interfaces, err := route.Interfaces()
	if err != nil {
		logging.Printf("split tunnel: the adapters were not read: %v", err)
		return nil
	}
	return splittunnel.Unreached(physical, interfaces, OwnAdapter(luid))
}

func (m *Manager) TrackedApplications() []string {
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	return m.splitTunnel.Tracked(AppSplitFrom(raw).Paths)
}

// UnappliedApplications are the chosen paths the driver or the kill switch could not name.
func (m *Manager) UnappliedApplications() []string {
	unapplied := m.splitTunnel.Rejected()
	for _, path := range m.killSwitch.Unnamed() {
		if !slices.Contains(unapplied, path) {
			unapplied = append(unapplied, path)
		}
	}
	return unapplied
}

func (m *Manager) UninstallSplitTunnel() error { return m.splitTunnel.Uninstall() }

// backendFor picks the backend. The proxy mode comes first and is refused under an active kill switch.
func (m *Manager) backendFor(protocol string, session ProxySession) (backend, error) {
	if session.Wanted() {
		if mode, _ := m.killSwitch.Choice(); mode != killswitch.Off {
			return nil, ErrProxyRefused
		}
		return m.proxy, nil
	}
	switch protocol {
	case protocolAwg, protocolWireGuard:
		return m.wireGuard, nil
	case protocolXray, protocolSSXray:
		return m.xray, nil
	default:
		return nil, fmt.Errorf("%w: protocol %q", ErrInvalidConfig, protocol)
	}
}

// reconnectWanted is the client's "reconnect automatically" as the config
// carries it.
func (m *Manager) reconnectWanted() bool {
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	return ReconnectOnNetworkChange(raw)
}

// WaitForDisconnected blocks until the tunnel is down or [timeout] runs out, and reports which.
func (m *Manager) WaitForDisconnected(timeout time.Duration) bool {
	signal := m.disconnected()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-signal:
		return true
	case <-timer.C:
		select {
		case <-signal:
			return true
		default:
			return false
		}
	}
}

func (m *Manager) disconnected() <-chan struct{} {
	m.mutex.Lock()
	if m.down == nil {
		m.down = make(chan struct{})
	}
	signal := m.down
	m.mutex.Unlock()

	// Registered before the state is read, and the engine's own state: a held start runs nothing.
	if active := m.activeBackend(); active == nil || active.Snapshot().State == StateDisconnected {
		m.releaseWaiters()
	}
	return signal
}

// awaitStopping lets a start decided just after a stop find the engine down, a stop returns before the tunnel is.
func (m *Manager) awaitStopping() {
	active := m.activeBackend()
	if active == nil || active.Snapshot().State != StateDisconnecting {
		return
	}
	if !m.WaitForDisconnected(restartShutdown) {
		logging.Printf("the tunnel did not come down before the next start")
	}
}

func (m *Manager) releaseWaiters() {
	m.mutex.Lock()
	down := m.down
	m.down = nil
	m.mutex.Unlock()
	if down != nil {
		close(down)
	}
}

// ownAdapter is the LUID of the tunnel's adapter, or zero while there is none.
func (m *Manager) ownAdapter() uint64 {
	if active := m.activeBackend(); active != nil {
		return active.adapterLUID()
	}
	return 0
}

func (m *Manager) activeBackend() backend {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.active
}

// sessionOf is the session [source] carries, while it is the active backend.
func (m *Manager) sessionOf(source backend) (int, bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.sessions, m.active == source
}

func (m *Manager) current(source backend) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.active == source
}
