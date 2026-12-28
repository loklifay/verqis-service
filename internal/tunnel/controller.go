package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/lockwatch"
	"verqis-service/internal/logging"
	"verqis-service/internal/netid"
	"verqis-service/internal/netstate"
	"verqis-service/internal/route"
	"verqis.local/netkit/proxyport"
	"verqis.local/pqpsk"

	"verqis.local/wgextras"
)

type State string

const (
	StateDisconnected  State = "disconnected"
	StateConnecting    State = "connecting"
	StateConnected     State = "connected"
	StateDisconnecting State = "disconnecting"
	StateReconnecting  State = "reconnecting"

	// StateWaiting is a start held until the machine has a network, only the manager reports it.
	StateWaiting State = "waiting"
)

type Snapshot struct {
	State        State
	ConnectedFor time.Duration

	// DNSGuard is off unless the tunnel owns its routes.
	DNSGuard killswitch.DNSGuardState

	// NameRouting is whether name rules act this session.
	NameRouting dnsroute.RoutingState

	// RoutesOwed is a session whose route set went in only partly and is laid again by itself.
	RoutesOwed bool

	// Resolver is what the session's resolver managed, independent of NameRouting.
	Resolver dnsroute.ResolverState

	// Settling is a session whose routes and resolver are still going in.
	Settling bool

	// KillSwitch is filled in by the manager, a backend leaves it empty.
	KillSwitch          killswitch.State
	KillSwitchShortfall killswitch.Shortfall

	// KillSwitchPrograms counts the programs the set in place holds by name, zero for the whole machine.
	KillSwitchPrograms int

	// Invisibility is filled in by the manager.
	Invisibility killswitch.InvisibilityState

	// AppBlock is filled in by the manager, with the counts of programs a set could not name.
	AppBlock      killswitch.AppBlockState
	AppBlockNamed int
	AppBlockAsked int

	// PauseLeft is how long until a paused tunnel comes back, zero otherwise.
	PauseLeft time.Duration

	// KillSwitchLifted: the chosen mode is off for now and owed back.
	KillSwitchLifted bool

	// KillSwitchTrialLeft is what remains of a trial of the strict mode, zero while none runs.
	KillSwitchTrialLeft time.Duration

	// RetryLeft is how long until a tunnel that is down or waiting is raised again, out of RetryWait, zero while nothing is owed.
	RetryLeft time.Duration
	RetryWait time.Duration

	// NetworkHeld: the soft kill switch keeps the network closed after a session that broke.
	NetworkHeld bool

	// CurrentNetwork is where the machine stands, zero when nothing answered.
	CurrentNetwork netid.Network

	// Network is whether the network under the tunnel reaches outside.
	Network netstate.State

	// Proxy is set only for a session that is a port.
	Proxy ProxyState

	// Entry is the server address the session leaves the machine for, zero while there is none.
	Entry netip.Addr

	DownByRule bool

	DownForPortal bool

	// StopAsked is a disconnected tunnel somebody stopped, as opposed to one that failed.
	StopAsked bool

	// Stops counts the stops somebody asked for since the service started.
	Stops uint64

	// Unsaved names the documents in force but not on disk after a retry failed too.
	Unsaved []string

	// Unanswered is a session raised again for its silence and quiet once more.
	Unanswered bool

	// Starved is an XRay session whose server answers too little of what it is asked.
	Starved bool

	// ForeignTunnels are other tunnels taking the session's traffic.
	ForeignTunnels []route.Capture

	DpiEngine DpiState

	// Session is who the running config says it belongs to, zero while disconnected.
	Session SessionIdentity

	// UnreachableGateways are local routes laid nowhere: no adapter stands on a subnet holding their gateway.
	UnreachableGateways []route.LocalRoute
}

// ProxyState is where to point a browser and, when shared, the address a neighbour dials.
type ProxyState struct {
	Listening netip.AddrPort
	Shared    bool
	// Reachable leads with the address the screen names first.
	Reachable []ProxyAddress

	// Clients is how many addresses hold a flow open on the port, -1 where the XRay core does not count them.
	Clients int

	// Guests are the invitations in force, nil where the session's port takes none.
	Guests []proxyport.GuestStatus
}

func (p ProxyState) Running() bool { return p.Listening.IsValid() }

const (
	pollInterval = time.Second

	// firstAnswerInterval is the look between two passes at a session coming up, whose routes wait for it.
	firstAnswerInterval = 100 * time.Millisecond

	// After this many silent ticks the UAPI pipe is worth complaining about.
	quietUAPITicks = 5

	// startTimeout: creating the adapter takes seconds, a first driver install longer.
	startTimeout = 45 * time.Second

	// handshakeGrace: an idle tunnel handshakes every two minutes, so three without one reads as reconnecting.
	handshakeGrace = 3 * time.Minute

	// handshakeTimeout is how long a running service may wait for a first handshake.
	handshakeTimeout = 90 * time.Second

	// statusFailureGrace: one failed reading is the carrier being busy, not a dead tunnel.
	statusFailureGrace = 3
)

// carrier is what holds the engine of one session: a tunnel service of its own
// on Windows, the engine inside this process on Linux.
type carrier interface {
	// prepare takes the parsed config and the first hop it runs inside, or nil.
	prepare(config *wgConfig, entry *Entry) error

	// resolve turns the server's name into an address outside the lifecycle lock, asking [named] resolvers first.
	resolve(ctx context.Context, named []string) error

	// create writes what resolve found and starts the engine under the lifecycle lock.
	create() error

	watch() carrierWatch

	// remove ends the engine and forgets its config, whatever state it is in.
	remove() error

	// current is the config the engine was raised with, its server resolved.
	current() *wgConfig

	// reshape lays [next]'s size, addresses and resolvers on the live adapter, and on failure puts the running ones back.
	reshape(next *wgConfig, entry *Entry) error

	// takes reports whether the running engine carries [next] through [entry], and whether the entry has to move.
	takes(next *wgConfig, entry *Entry) (takes, moves bool)

	// enter carries the engine on the resolved [entry] sized for [next], done(true) closes the hop it gave way to.
	enter(next *wgConfig, entry *Entry) (done func(kept bool), err error)

	// followUplink sizes a session that names no size to the uplink again, restart is true where only a new raise can.
	followUplink() (restart bool, err error)

	// resize leaves the peer alone, zero is the uplink's size. taken is false where a hop is to be sized anew.
	resize(mtu uint16) (taken bool, err error)

	// sizeGuessed is a session sized while its uplink would not read.
	sizeGuessed() bool

	// raiseOpen has the next [create] raise the engine without the block of its own, [restrict] puts it in.
	raiseOpen(open bool)

	// open takes the running engine's own block off and [restrict] puts the config's back.
	open() error
	restrict() error
}

type carrierWatch interface {
	// phase answers where the engine stands, the error is why it ended or could not be read.
	phase() (carrierPhase, error)
	close()
}

type carrierPhase int

const (
	phaseUnknown carrierPhase = iota
	phaseStarting
	phaseRunning
	phaseEnded
)

// Controller owns the tunnel: one at a time, started and stopped by the client.
type Controller struct {
	carrier carrier

	// Emitted from the monitor goroutine.
	OnState      func(Snapshot)
	OnStatistics func(Statistics)
	OnError      func(error)

	mutex      lockwatch.Mutex
	quietTicks int

	// lifecycle serializes registering, starting, stopping and removing the tunnel service.
	lifecycle lockwatch.Mutex

	// settling holds a start off until the manager has heard the previous session go down.
	settling lockwatch.Mutex

	// The resolver of the session, nil unless something asked for one.
	names *dnsroute.Server

	// namesRouter installs the resolver's host routes, its way past the tunnel changes with the network.
	namesRouter *dnsroute.HostRouter

	// observer decides by the name rules, which a live change replaces.
	observer *dnsroute.Observer

	// physical is the way out the resolver and the routes past the tunnel were last pointed at.
	physical route.Physical

	unreachableGateways []route.LocalRoute

	// bypass routes sit on an interface we do not own and outlive the session unless removed.
	bypass route.Bypass
	// layRoutesPast stands in for [route.Bypass.Lay] in a test.
	layRoutesPast func(route.Physical, []netip.Prefix, func() bool) (int, []netip.Prefix, error)

	// nameRoutes records the resolver's host routes across every session's router.
	nameRoutes route.Ledger

	// staleRoutes are tunnel routes a live change let go of that would not delete.
	staleRoutes routeDebt

	// owedLays is the session's route set that went in only partly.
	owedLays layDebt
	// laying keeps a retry of [owedLays] off the routes while a live change moves them.
	laying sync.Mutex
	// owedFollows is the moves of routes past the tunnel that did not go in.
	owedFollows layDebt
	routesOwed  bool
	// owedResolver is a resolver whose listener died, raised again until one binds.
	owedResolver layDebt
	// owedAdapter is an adapter that did not appear in time, looked for again.
	owedAdapter     layDebt
	owedNetworkRead layDebt
	// owedUplink is a session that could not follow its uplink's size.
	owedUplink layDebt
	// rebinding keeps a late reading of the network from landing over a later one.
	rebinding sync.Mutex
	// owedRemoval is an engine a stop left registered, taken away again until it goes or the next session starts.
	owedRemoval layDebt
	// routesLUID is the adapter the session moved the tunnel service's routes on.
	routesLUID uint64
	// forgetRoutes stands in for [route.ForgetRoutes] in a test.
	forgetRoutes func(luid uint64)
	// findAdapterBy stands in for [route.Find] in a test.
	findAdapterBy func(wait time.Duration) (*route.Adapter, error)
	// readPhysical stands in for [route.PhysicalInterface] in a test.
	readPhysical func(tunnel uint64) (route.Physical, error)

	// dnsGuard exists only while the routes are ours.
	dnsGuard      killswitch.DNSGuard
	dnsGuardState killswitch.DNSGuardState
	// protectNames installs the guard, nil is [dnsGuard]'s own.
	protectNames func(allowed, excepted, upstream []netip.Addr, besideDriver bool, current func() bool) error
	// guarding lets one set in at a time, guarded is the generation that raised one.
	guarding sync.Mutex
	guarded  int
	// checking lets one resolver check at a time open the guard.
	checking sync.Mutex
	// checkedResolver is let through the guard for this process while it is checked.
	checkedResolver netip.Addr
	// owedGuard is a guard that did not go in, tried again by the policy.
	owedGuard layDebt

	// refusals is the refusal set, independent of the kill switch mode, coming down with the session.
	refusals killswitch.RefusalGuard
	// installRefusals opens the set or replaces it with [carry], nil is [refusals]' own.
	installRefusals func(refusals killswitch.Refusals, carry bool, current func() bool) error
	// owedRefusals is a set that did not go in, tried again by the policy.
	owedRefusals layDebt

	// stranded refuses what is to go past the tunnel where the network has no way out, replaced on every network.
	stranded killswitch.StrandedGuard

	nameRoutingState dnsroute.RoutingState
	resolverState    dnsroute.ResolverState

	// namesMissing turns an active name routing degraded, kept apart so the observer may speak first.
	namesMissing bool
	// missingReports orders the readings of [namesMissing] from the observer.
	missingReports sync.Mutex
	// refusalsFailed fails the name routing whatever the routes did, until the refusal set stands.
	refusalsFailed bool

	// settled is set once [Controller.raiseSession] has returned.
	settled bool

	routing NameRouting

	// What the session decides by, kept for a question about a route.
	table routeTable

	// OnServerResolved is called once every server the session dials is an address.
	OnServerResolved func()

	// OnUplinkOutgrown is set by the manager and called where only a restart follows the uplink's
	// size. False asks again later.
	OnUplinkOutgrown func() bool

	// OnAdapterReady is set by the manager and called once the adapter exists.
	OnAdapterReady func(luid uint64, bypass []netip.Prefix)

	// OnBypassPermits is set by the manager and called whenever the bypass addresses change.
	OnBypassPermits func(bypass []netip.Prefix)

	// AllowedResolvers is set by the manager and asked as the DNS guard goes up.
	AllowedResolvers func() []netip.Addr

	// systemResolvers are what a [NameRouting.SystemDNS] session names with, read again whenever the network moves.
	systemResolvers []netip.Addr
	// owedSystemResolvers reads again a list that would not read.
	owedSystemResolvers layDebt
	// readResolvers stands in for [route.SystemResolvers] in a test.
	readResolvers func(exclude uint64) ([]netip.Addr, error)

	// OnSystemResolvers is set by the manager: the kill switch opens the DNS ports to them, nil clears.
	OnSystemResolvers func(resolvers []netip.Addr)

	// TunnelGate is set by the manager, every address a name answer routes into the tunnel is opened in it.
	TunnelGate tunnelGate

	// AnswerPermits is set by the manager, the kill switch lets out every address a name answer routes past the tunnel.
	AnswerPermits answerPermits

	state      State
	since      time.Time
	handshakes HandshakeHistory
	endpoint   netip.AddrPort
	luid       uint64

	// entryServer is where a chain's own sockets leave the machine for.
	entry       *Entry
	entryServer netip.Addr

	// beside is the adapter of the other engine's session this start rises beside to take over.
	beside uint64
	// openBeside is whether this session was raised without the block its config asks for.
	openBeside bool

	// running is when the tunnel service was first seen running, the screen's clock starts at the handshake.
	running time.Time

	// awake is the last wake under the session, time asleep is no silence of the peer's.
	awake time.Time

	// hopper moves the session's entrance inside the client's band, hopPlan.
	hopper  *wgextras.Hopper
	hopPlan wgextras.HopPlan

	// coverProfile is read at every start and replaced live.
	coverProfile TrafficCover
	coverStand   coverAdapter
	cover        atomic.Pointer[coverSession]
	coverSpent   wgextras.CoverTally

	serverResolvers []string

	// ownFilters: the tunnel service blocks outside the tunnel itself, so the kill switch stays out.
	ownFilters bool

	// The post-quantum exchange, changes to the live interface go through uapiRequests.
	postQuantumPlan   PostQuantumPlan
	installation      pqpsk.Installation
	postQuantum       atomic.Int32
	postQuantumCancel context.CancelFunc
	uapiRequests      chan *uapiRequest

	// uapiTurn refuses a change asked before an exchange was called off.
	uapiTurn atomic.Uint64

	generation    int
	attempt       context.Context
	cancelAttempt context.CancelFunc
}

func NewController(executable string) (*Controller, error) {
	held, err := newCarrier(executable)
	if err != nil {
		return nil, err
	}
	return &Controller{
		mutex:            lockwatch.Mutex{Name: "the state of the tunnel"},
		lifecycle:        lockwatch.Mutex{Name: "the life of the tunnel service"},
		settling:         lockwatch.Mutex{Name: "the end of the tunnel against the next start"},
		carrier:          held,
		state:            StateDisconnected,
		dnsGuardState:    killswitch.DNSGuardOff,
		nameRoutingState: dnsroute.RoutingOff,
		resolverState:    dnsroute.ResolverOff,
		hopper:           wgextras.NewHopper(),
		uapiRequests:     make(chan *uapiRequest, 1),
	}, nil
}

// Reset removes what an interrupted session left behind: a tunnel service still
// registered from before a crash and the config file it was reading, or the
// routes and rules of an engine that died with its process.
func (c *Controller) Reset() {
	if err := c.remove(); err != nil {
		logging.Unexpected(logging.TunnelLeftover,
			"could not remove a leftover tunnel service: %v", err)
	}
	c.bypass.ClearLeftover()
	c.nameRoutes.ClearLeftover()
}

// routesLeft is how many routes past the tunnel would not be taken back yet, they outlive their session.
func (c *Controller) routesLeft() int {
	return c.bypass.Pending() + c.nameRoutes.Pending()
}

// remove takes the engine and its config away, under the lifecycle lock.
func (c *Controller) remove() error {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	return c.carrier.remove()
}

func (c *Controller) Snapshot() Snapshot {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.snapshotLocked()
}

func (c *Controller) snapshotLocked() Snapshot {
	snapshot := Snapshot{
		State:       c.state,
		DNSGuard:    c.dnsGuardState,
		NameRouting: c.nameRoutingLocked(),
		RoutesOwed:  c.routesOwed,
		Resolver:    c.resolverState,
		Settling: !c.settled && c.state != StateDisconnected &&
			c.state != StateDisconnecting,
		UnreachableGateways: c.unreachableGateways,
	}
	if !c.since.IsZero() {
		snapshot.ConnectedFor = time.Since(c.since)
	}
	return snapshot
}

// Start validates the config and raises the tunnel on a goroutine, the client follows the state stream.
// It returns before anything is looked up, the session's own attempt ends its lookups.
func (c *Controller) Start(_ context.Context, raw []byte) error {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return ErrInvalidConfig
	}
	config, err := wgConfigOf(document)
	if err != nil {
		return err
	}
	entry, err := entryOf(document)
	if err != nil {
		return err
	}
	// Outside the mutex: the country table is read from disk.
	routing, err := routingWithCountriesOf(document)
	if err != nil {
		logging.Printf("name routing: %v", err)
		return err
	}
	extras := sessionExtrasOf(document, routing)

	c.settling.Lock()
	c.mutex.Lock()
	if c.state != StateDisconnected {
		c.mutex.Unlock()
		c.settling.Unlock()
		return ErrAlreadyRunning
	}
	c.routing = routing
	c.table = extras.table
	c.entry = entry
	c.entryServer = netip.Addr{}
	c.openBeside = c.beside != 0 && restrictsTraffic(config)
	c.ownFilters = restrictsTraffic(config) && !c.openBeside
	c.carrier.raiseOpen(c.openBeside)
	c.hopPlan = extras.hop
	c.hopper.Reset()
	c.hopper.SetPlan(c.hopPlan)
	c.coverProfile = extras.cover
	c.serverResolvers = extras.resolvers
	c.postQuantumPlan = extras.postQuantum
	c.installation, _ = installationOf(config)
	if c.postQuantumCancel != nil {
		c.postQuantumCancel()
		c.postQuantumCancel = nil
	}
	c.postQuantum.Store(int32(pqpsk.StateOff))
	generation := c.nextGenerationLocked()
	c.state = StateConnecting
	c.since = time.Time{}
	c.running = time.Time{}
	c.awake = time.Time{}
	c.handshakes = HandshakeHistory{}
	c.settled = false
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()
	c.emitState(snapshot)
	c.settling.Unlock()

	if err = c.carrier.prepare(config, entry); err != nil {
		logging.Unexpected(logging.TunnelConfigUnwritable,
			"could not write the tunnel config: %v", err)
		c.fail(generation, failedAt(StageConfig, ErrStartFailed, err))
		return nil
	}

	go c.run(generation)
	return nil
}

func (c *Controller) Stop() {
	c.mutex.Lock()
	if c.state == StateDisconnected || c.state == StateDisconnecting {
		c.mutex.Unlock()
		return
	}
	c.nextGenerationLocked()
	c.state = StateDisconnecting
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()
	c.emitState(snapshot)

	go func() {
		// A panic on the way down must still settle.
		defer func() {
			if reason := recover(); reason != nil {
				logging.ReportPanic("stopping the tunnel", reason)
				c.settle(StateDisconnected)
			}
		}()
		if err := c.remove(); err != nil {
			logging.Unexpected(logging.TunnelUnstoppable,
				"could not stop the tunnel service: %v", err)
			c.oweRemoval()
		}
		c.settle(StateDisconnected)
	}()
}

// oweRemoval takes the engine away again after a stop that could not.
// The next session's start replaces any it finds, so a retry yields to it.
func (c *Controller) oweRemoval() {
	c.mutex.Lock()
	generation := c.generation
	c.mutex.Unlock()
	current := func() bool { return c.current(generation) }
	c.owedRemoval.owe(func() bool {
		c.lifecycle.Lock()
		defer c.lifecycle.Unlock()
		if !current() {
			return true
		}
		if err := c.carrier.remove(); err != nil {
			logging.Printf("the tunnel service a stop left is still there: %v", err)
			return false
		}
		return true
	}, func() {
		logging.Printf("the tunnel service a stop left is gone")
	}, current)
}

// run takes the tunnel down on a panic: the process holds the kill switch
// filters while the tunnel service carries traffic on its own.
func (c *Controller) run(generation int) {
	defer func() {
		if reason := recover(); reason != nil {
			logging.ReportPanic("the tunnel", reason)
			c.fail(generation, failedAt(StagePanic, ErrStartFailed, nil))
		}
	}()

	started, err := c.create(generation)
	if err != nil {
		if errors.Is(err, ErrServerUnresolved) {
			logging.Printf("the tunnel did not start: %v", err)
			c.fail(generation, ErrServerUnresolved)
			return
		}
		logging.Unexpected(logging.TunnelUnstartable,
			"could not start the tunnel service: %v", err)
		c.fail(generation, failedAt(StageEngine, ErrStartFailed, err))
		return
	}
	if !started {
		return
	}
	c.oweGuessedSize(generation)
	// Acted on outside monitor, which holds a handle that removing the service waits for.
	if reason := c.monitor(generation); reason != nil {
		c.fail(generation, reason)
	}
}

// create starts the engine under the lifecycle lock, unless the session is already over.
// The resolve step runs outside the lock, so a slow resolver keeps no stop waiting.
func (c *Controller) create(generation int) (bool, error) {
	c.mutex.Lock()
	named, ctx := c.serverResolvers, c.attemptLocked(generation)
	c.mutex.Unlock()
	if err := c.carrier.resolve(ctx, named); err != nil {
		if !c.current(generation) {
			return false, nil
		}
		return false, err
	}
	c.mutex.Lock()
	if c.generation == generation && c.entry != nil {
		c.entryServer = c.entry.server()
	}
	current := c.generation == generation
	c.mutex.Unlock()
	if current && c.OnServerResolved != nil {
		c.OnServerResolved()
	}
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	if !c.current(generation) {
		return false, nil
	}
	err := c.carrier.create()
	return err == nil, err
}

// monitor polls the carrier and the UAPI and answers why the session ended, or
// nil.
func (c *Controller) monitor(generation int) error {
	ticker := time.NewTicker(firstAnswerInterval)
	defer ticker.Stop()

	// One UAPI connection per session, owned by this goroutine.
	uapi := &uapiConnection{}
	defer uapi.close()
	meter := &bypassMeter{}
	ports := &portWatch{}

	watcher := c.carrier.watch()
	defer watcher.close()

	var clock wallClock
	started := time.Now()
	failures := 0
	comingUp := true
	var passed time.Time
	for now := range ticker.C {
		if !c.current(generation) {
			return nil
		}
		if comingUp && now.Sub(passed) < pollInterval && !c.movedOn(watcher, uapi) {
			continue
		}
		passed = now
		phase, err := watcher.phase()
		if phase == phaseUnknown {
			failures++
			if failures < statusFailureGrace {
				continue
			}
			logging.Printf("the tunnel went missing: %v", err)
			return failedAt(StageEngineMissing, ErrStartFailed, err)
		}
		failures = 0
		switch phase {
		case phaseStarting:
			if time.Since(started) > startTimeout {
				logging.Printf("the tunnel never finished starting")
				return failedAt(StageStartTimeout, ErrStartFailed, nil)
			}
		case phaseRunning:
			if reason := c.observe(generation, uapi, meter, ports, &clock); reason != nil {
				logging.Printf("no handshake completed in %v", handshakeTimeout)
				return reason
			}
			if comingUp && c.Snapshot().State == StateConnected {
				comingUp = false
				ticker.Reset(pollInterval)
			}
		default:
			return err
		}
	}
	return nil
}

// movedOn answers whether a session coming up got somewhere since the last pass: its engine runs,
// or its server answered.
func (c *Controller) movedOn(watcher carrierWatch, uapi *uapiConnection) bool {
	if phase, _ := watcher.phase(); phase != phaseRunning {
		return false
	}
	c.mutex.Lock()
	seen := !c.running.IsZero()
	c.mutex.Unlock()
	if !seen {
		return true
	}
	statistics, err := uapi.read()
	return err == nil && !statistics.LastHandshake.IsZero()
}

// observe reads the session once and answers why it must end, or nil. The state goes out before
// the counters. One moment is read for a sleep and for the age of the handshake: the tick that
// brought it here may have waited out the sleep in its channel.
func (c *Controller) observe(
	generation int, uapi *uapiConnection, meter *bypassMeter, ports *portWatch, clock *wallClock,
) error {
	statistics, err := uapi.read()
	now := time.Now()
	statistics.Sampled = now
	_, woke := clock.read(now)
	// The read ran unlocked, a session that ended meanwhile must publish nothing.
	if !c.current(generation) {
		return nil
	}
	if err != nil {
		c.noteQuietUAPI(err)
	} else {
		c.noteAnsweringUAPI()
		measureBypass(meter, &statistics, c.adapterLUID())
		c.moveEntrance(uapi, &statistics)
		c.coverSessionCounters(&statistics)
		c.newPortIfDue(uapi, ports, statistics, woke)
		c.serveUAPIRequest(generation, uapi)
		statistics.PostQuantum = int(c.postQuantum.Load())
	}

	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		return nil
	}
	if err == nil && !statistics.LastHandshake.IsZero() {
		c.handshakes.note(statistics.LastHandshake)
	}
	if err == nil && statistics.Endpoint.IsValid() {
		c.endpoint = statistics.Endpoint
	}
	first := c.running.IsZero()
	if first {
		c.running = now
	}
	if woke && c.state != StateReconnecting {
		c.awake = now
	}
	state, failure := stateOf(c.running, c.handshakes.Last, c.awake, now)
	if state == StateConnected && c.since.IsZero() {
		c.since = now
	}
	routing := c.routing
	changed := state != c.state
	c.state = state
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()

	if failure != nil {
		return failure
	}
	if changed {
		c.emitState(snapshot)
	}
	if err == nil && c.OnStatistics != nil {
		c.OnStatistics(statistics)
	}
	if first {
		go func() {
			// A panic must name a state too.
			defer func() {
				if reason := recover(); reason != nil {
					logging.ReportPanic("raising the session", reason)
					c.noteNameRouting(generation, dnsroute.RoutingFailed)
				}
			}()
			c.raiseSession(generation, routing)
		}()
	}
	return nil
}

// stateOf is what a session whose tunnel service is running amounts to at now,
// and the reason it has to end once it has waited for a first handshake longer
// than [handshakeTimeout]. Both waits count from awake when it is later.
func stateOf(running, handshake, awake, now time.Time) (State, error) {
	if handshake.IsZero() {
		if now.Sub(later(running, awake)) > handshakeTimeout {
			return StateConnecting, ErrHandshakeTimeout
		}
		return StateConnecting, nil
	}
	if now.Sub(later(handshake, awake)) > handshakeGrace {
		return StateReconnecting, nil
	}
	return StateConnected, nil
}

// newPortIfDue moves a session that stopped hearing back onto a new local port,
// unless its config names the port.
func (c *Controller) newPortIfDue(uapi *uapiConnection, ports *portWatch, statistics Statistics, woke bool) {
	if !ports.due(statistics.Sampled, statistics.ReceivedBytes, statistics.SentBytes, statistics.LastHandshake, woke) {
		return
	}
	c.returnToInstallation(uapi)
	if config := c.carrier.current(); config == nil || config.Interface.ListenPort != 0 {
		return
	}
	if err := uapi.newPort(); err != nil {
		logging.Printf("the session stopped hearing back and stayed on its port: %v", err)
		return
	}
	logging.Printf("the session stopped hearing back and went on a new local port")
}

func (c *Controller) moveEntrance(uapi *uapiConnection, statistics *Statistics) {
	command, move := c.hopper.Tick(time.Now(), wgextras.HopReading{
		PeerKey:  statistics.PeerKey,
		Endpoint: statistics.Endpoint,
		Received: statistics.ReceivedBytes,
		Sent:     statistics.SentBytes,
	})
	if move {
		if err := uapi.moveEndpoint(command.PeerKey, command.Endpoint); err != nil {
			logging.Printf("the entrance of the session did not move: %v", err)
		}
	}
	statistics.Hop = c.hopper.State()
}

// coverSessionCounters moves cover out of the session counters into its own, the engine's wrapping stays counted.
func (c *Controller) coverSessionCounters(statistics *Statistics) {
	var running *wgextras.CoverGenerator
	if cover := c.cover.Load(); cover != nil {
		running = cover.CoverGenerator
		statistics.CoverAnswering = int(cover.Answering())
	}
	sent, received := c.coverSpent.Spent(running)
	statistics.ReceivedBytes = withoutCover(statistics.ReceivedBytes, received)
	statistics.SentBytes = withoutCover(statistics.SentBytes, sent)
	statistics.CoverBytes = sent + received
}

// withoutCover never goes below zero: the two counters are read a moment apart.
func withoutCover(counted, cover uint64) uint64 {
	if counted <= cover {
		return 0
	}
	return counted - cover
}

// setCoverPlan changes the live profile: removing it stops the generator, other targets start the search over.
// Before the adapter stands the profile waits for [Controller.startCover].
func (c *Controller) setCoverPlan(cover TrafficCover) {
	c.mutex.Lock()
	c.coverProfile = cover
	running, stand, generation := c.cover.Load(), c.coverStand, c.generation
	if running != nil && cover.Sendable() && running.aims(cover) {
		running.SetPlan(cover.Plan.Capped(running.mtu))
		c.mutex.Unlock()
		return
	}
	c.mutex.Unlock()

	c.stopCover()
	if cover.Sendable() && stand != nil {
		go c.startCover(generation, stand)
	}
}

// capCover keeps the packets of a running generator within the adapter's size after it moved.
func (c *Controller) capCover() {
	running := c.cover.Load()
	if running == nil {
		return
	}
	mtu, err := running.adapter.MTU(running.source.Is6())
	if err != nil {
		logging.Printf("cover could not read the size of the tunnel: %v", err)
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.cover.Load() == running && running.mtu != mtu {
		running.mtu = mtu
		running.SetPlan(c.coverProfile.Plan.Capped(mtu))
	}
}

// stopCover stops the generator and waits briefly, what it spent stays out of the session's counters.
func (c *Controller) stopCover() {
	if cover := c.cover.Swap(nil); cover != nil {
		c.coverSpent.Retire(cover.CoverGenerator, coverShutdownLimit)
	}
}

// endCover stops the generator and resets the counters it was taken out of.
func (c *Controller) endCover() {
	c.stopCover()
	c.coverSpent.Reset()
}

// setHopPlan keeps a hop awaiting proof, see [wgextras.Hopper.SetPlan].
func (c *Controller) setHopPlan(plan wgextras.HopPlan) {
	c.mutex.Lock()
	c.hopPlan = plan
	c.mutex.Unlock()
	c.hopper.SetPlan(plan)
}

// noteQuietUAPI logs once: the pipe appears a moment after the service.
func (c *Controller) noteQuietUAPI(err error) {
	c.mutex.Lock()
	c.quietTicks++
	ticks := c.quietTicks
	c.mutex.Unlock()
	if ticks == quietUAPITicks {
		logging.Printf("the tunnel is up but its UAPI stays quiet: %v", err)
	}
}

func (c *Controller) noteAnsweringUAPI() {
	c.mutex.Lock()
	complained := c.quietTicks >= quietUAPITicks
	c.quietTicks = 0
	c.mutex.Unlock()
	if complained {
		logging.Printf("the UAPI of the tunnel answers again")
	}
}

// note records a state a background goroutine of [generation] learned and emits it when it changed.
// A late word from an earlier session is dropped.
func note[T comparable](c *Controller, generation int, field *T, state T) {
	c.mutex.Lock()
	if c.generation != generation || *field == state {
		c.mutex.Unlock()
		return
	}
	*field = state
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()
	c.emitState(snapshot)
}

func (c *Controller) noteDNSGuard(generation int, state killswitch.DNSGuardState) {
	note(c, generation, &c.dnsGuardState, state)
}

func (c *Controller) noteNameRouting(generation int, state dnsroute.RoutingState) {
	note(c, generation, &c.nameRoutingState, state)
}

func (c *Controller) noteNamesMissing(generation int, missing bool) {
	note(c, generation, &c.namesMissing, missing)
}

// Called with the mutex held.
func (c *Controller) nameRoutingLocked() dnsroute.RoutingState {
	if c.refusalsFailed {
		return dnsroute.RoutingFailed
	}
	if c.nameRoutingState == dnsroute.RoutingActive && c.namesMissing {
		return dnsroute.RoutingDegraded
	}
	return c.nameRoutingState
}

func (c *Controller) noteResolver(generation int, state dnsroute.ResolverState) {
	note(c, generation, &c.resolverState, state)
}

func (c *Controller) noteSettled(generation int) {
	note(c, generation, &c.settled, true)
}

// fail ends the session of [generation], moving to disconnecting at once so a concurrent stop does not settle twice.
func (c *Controller) fail(generation int, reason error) {
	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		return
	}
	c.nextGenerationLocked()
	c.state = StateDisconnecting
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()

	if c.OnError != nil {
		c.OnError(reason)
	}
	c.emitState(snapshot)
	if err := c.remove(); err != nil {
		logging.Unexpected(logging.TunnelUnstoppable,
			"could not stop the tunnel service after a failure: %v", err)
		c.oweRemoval()
	}
	c.settle(StateDisconnected)
}

// settle is the one place a tunnel stops being up, so the session's routes come off here.
func (c *Controller) settle(state State) {
	if state == StateDisconnected {
		c.endCover()
		c.stopPostQuantum()
		c.stopNameRouting()
		// The tunnel resolver's answers would outlive the session by their TTL.
		if err := route.FlushResolverCache(); err != nil {
			logging.Printf("the DNS cache keeps answers from the tunnel: %v", err)
		}
		c.mutex.Lock()
		met := []uint64{c.luid, c.routesLUID}
		forget := c.forgetRoutes
		c.routesLUID = 0
		c.mutex.Unlock()
		if forget == nil {
			forget = route.ForgetRoutes
		}
		for _, luid := range met {
			if luid != 0 {
				forget(luid)
			}
		}
	}
	c.settling.Lock()
	defer c.settling.Unlock()
	c.mutex.Lock()
	c.state = state
	c.since = time.Time{}
	c.running = time.Time{}
	c.awake = time.Time{}
	c.handshakes = HandshakeHistory{}
	c.endpoint = netip.AddrPort{}
	c.entry, c.entryServer = nil, netip.Addr{}
	c.luid = 0
	c.quietTicks = 0
	c.dnsGuardState = killswitch.DNSGuardOff
	c.nameRoutingState = dnsroute.RoutingOff
	c.namesMissing = false
	c.refusalsFailed = false
	c.routesOwed = false
	c.resolverState = dnsroute.ResolverOff
	c.settled = false
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()
	c.emitState(snapshot)
}

// serverEndpoint is the peer address the UAPI last reported, without the port, a chain's is its first hop.
func (c *Controller) serverEndpoint() netip.Addr {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.entry != nil {
		return c.entryServer
	}
	return c.endpoint.Addr()
}

// adapterLUID is looked up once when the session is raised, since the adapter
// belongs to a child service.
func (c *Controller) adapterLUID() uint64 {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.luid
}

// roams: UDP has no connection to lose, and a sleep past [handshakeGrace] already reads as reconnecting.
func (c *Controller) roams() bool { return true }

// fitToUplink sizes the live session to the uplink again, answering whether
// only a restart can.
func (c *Controller) fitToUplink() bool {
	c.mutex.Lock()
	generation := c.generation
	c.mutex.Unlock()
	restart, err := c.followUplink(generation)
	if err != nil {
		c.oweUplink(generation)
	}
	return restart
}

func (c *Controller) followUplink(generation int) (bool, error) {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	if !c.current(generation) {
		return false, nil
	}
	restart, err := c.carrier.followUplink()
	if err != nil {
		logging.Printf("the tunnel could not follow the uplink's size: %v", err)
		return false, err
	}
	c.capCover()
	return restart, nil
}

// uplinkTries spans about a quarter of an hour, past which the next network event asks again.
const uplinkTries = 8

// oweUplink sizes the session to the uplink again later, as no network event
// follows one that could not be read. Called without the lifecycle lock.
func (c *Controller) oweUplink(generation int) {
	tries := 0
	c.owedUplink.owe(func() bool {
		tries++
		restart, err := c.followUplink(generation)
		followed := err == nil && (!restart || c.OnUplinkOutgrown == nil || c.OnUplinkOutgrown())
		return followed || tries == uplinkTries
	}, func() {}, func() bool { return c.current(generation) })
}

// oweGuessedSize owes the uplink's size to a session just sized without it.
func (c *Controller) oweGuessedSize(generation int) {
	c.lifecycle.Lock()
	guessed := c.current(generation) && c.carrier.sizeGuessed()
	c.lifecycle.Unlock()
	if guessed {
		c.oweUplink(generation)
	}
}

func (c *Controller) tableLocked() routeTable {
	table := c.table
	table.followed = followedLocalNetworks(table.routing, c.physical)
	return table
}

func (c *Controller) explainRoute(name string, addresses []netip.Addr) (RouteAnswer, error) {
	c.mutex.Lock()
	connected := c.state == StateConnected || c.state == StateReconnecting
	table, server := c.tableLocked(), c.names
	c.mutex.Unlock()
	if !connected {
		return RouteAnswer{}, ErrNoRouteAnswer
	}

	if server != nil {
		table.heldBy = server.HoldingOf
	}
	answer := RouteAnswer{
		Engine:       "service",
		Explanations: table.explain(name, addresses, countriesOf(table.routing.Countries)),
	}
	if name == "" {
		return answer, nil
	}
	// Without its own resolver the session names the config's servers.
	answer.Resolver = &ResolverAnswer{Route: string(dnsroute.ResolverTunnel)}
	if server != nil {
		choice, address := server.ResolverOf(name)
		answer.Resolver = &ResolverAnswer{Route: string(choice)}
		if address.IsValid() {
			answer.Resolver.Address = address.String()
		}
	}
	return answer, nil
}

func (c *Controller) handshakeHistory() HandshakeHistory {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.handshakes
}

func (c *Controller) resolverActivity() dnsroute.Activity {
	if server := c.resolver(); server != nil {
		return server.Activity()
	}
	return dnsroute.Activity{}
}

func (c *Controller) resolverCounts() dnsroute.Counts {
	if server := c.resolver(); server != nil {
		return server.Counts()
	}
	return dnsroute.Counts{}
}

// resolver is the session's own, nil where none is raised.
func (c *Controller) resolver() *dnsroute.Server {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.names
}

// ruleDestinations are what rules route into the tunnel for every program.
func (c *Controller) ruleDestinations() []netip.Prefix {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.routing.RuleDestinations()
}

func (c *Controller) killSwitchState() killswitch.TunnelState {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return killswitch.TunnelState{OwnFilters: c.ownFilters, LUID: c.luid}
}

// noteAdapter records the interface for the manager, a second search could find the next session's adapter.
func (c *Controller) noteAdapter(generation int, luid uint64, bypass []netip.Prefix) {
	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		return
	}
	c.luid = luid
	c.mutex.Unlock()

	if c.OnAdapterReady != nil {
		c.OnAdapterReady(luid, bypass)
	}
}

// nextGenerationLocked ends what the session left behind still looks up.
func (c *Controller) nextGenerationLocked() int {
	if c.cancelAttempt != nil {
		c.cancelAttempt()
	}
	c.generation++
	c.coverStand = nil
	c.attempt, c.cancelAttempt = context.WithCancel(context.Background())
	return c.generation
}

// attemptLocked is already ended for a session left behind.
func (c *Controller) attemptLocked(generation int) context.Context {
	if c.generation == generation && c.attempt != nil {
		return c.attempt
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	return ended
}

func (c *Controller) current(generation int) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.generation == generation
}

func (c *Controller) emitState(snapshot Snapshot) {
	if c.OnState != nil {
		c.OnState(snapshot)
	}
}
