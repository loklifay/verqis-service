package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"

	"verqis.local/wgextras"
)

// xrayController holds XRay in this process: the session dies with the manager.
// The session mechanics are [inProcessSession], shared with the port.
type xrayController struct {
	inProcessSession

	OnAdapterReady func(luid uint64, bypass []netip.Prefix)

	// OnServerResolved is called once every server the session dials is an address.
	OnServerResolved func()

	// OnBypassPermits is told the session's ways past the tunnel as the network narrows them.
	OnBypassPermits func(bypass []netip.Prefix)

	// OnServersAhead is called and waited for once [xrayController.serverEndpoints] grew ahead of a change.
	OnServersAhead func()

	session   *xray.Session
	endpoint  netip.Addr
	endpoints []netip.Addr

	// beside is the adapter of the other engine's session the next start rises beside.
	beside uint64

	// routes are the session's own under an including list of programs.
	routes []netip.Prefix

	permits xrayPermits

	// granted is what the kill switch was last told the session lets past.
	granted []netip.Prefix

	// bypass holds the networks behind a local gateway laid past the adapter, outliving the session.
	bypass      route.Bypass
	unreachable []route.LocalRoute

	// owedLocal is a set of [bypass] that went in only partly, laid again on a fresh read.
	owedLocal layDebt
	// owedMove is a move the session followed only partly.
	owedMove layDebt
	// following keeps a late reading of the network from landing over a later one.
	following sync.Mutex
	// laying holds a retry's read of the network and its lay together.
	laying sync.Mutex

	// layRoutesPast and readNetwork are replaceable in tests.
	layRoutesPast func(route.Physical, []netip.Prefix, func() bool) (int, []netip.Prefix, error)
	readNetwork   func() (route.Physical, bool)
	// rebindUplink is [xray.Session.Rebind] of the session running, replaceable in tests.
	rebindUplink func() error
}

func newXrayController() *xrayController {
	controller := &xrayController{
		inProcessSession: inProcessSession{state: StateDisconnected, Name: "xray"},
	}
	controller.Describe = func(snapshot *Snapshot) {
		snapshot.UnreachableGateways = controller.unreachable
	}
	controller.rebindUplink = controller.rebindSession
	return controller
}

// adapterLUID is the adapter this backend runs on, or zero when nothing runs.
func (c *xrayController) adapterLUID() uint64 {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.session == nil {
		return 0
	}
	return c.session.AdapterLUID()
}

// ruleDestinations are the session's routes but the defaults.
func (c *xrayController) ruleDestinations() []netip.Prefix {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return withoutDefaults(c.routes)
}

// XRay installs no filters of its own.
func (c *xrayController) killSwitchState() killswitch.TunnelState {
	return killswitch.TunnelState{LUID: c.adapterLUID()}
}

// The core's router acts on names itself, so no resolver is watched.
func (c *xrayController) resolverActivity() dnsroute.Activity {
	return dnsroute.Activity{}
}

func (c *xrayController) resolverCounts() dnsroute.Counts { return dnsroute.Counts{} }

func (c *xrayController) handshakeHistory() HandshakeHistory { return HandshakeHistory{} }

// The core resolves inside itself, only the uplink its dials are pinned to follows a move.
func (c *xrayController) rebindToNetwork() {
	c.mutex.Lock()
	generation := c.generation
	c.mutex.Unlock()
	if !c.followMove(generation) {
		c.oweMove(generation)
	}
}

// followMove points the core's dials and then the routes and permits at the network.
// It answers false where either half did not go through.
func (c *xrayController) followMove(generation int) bool {
	c.following.Lock()
	defer c.following.Unlock()
	err := c.rebindUplink()
	if err != nil {
		logging.Printf("xray: the server's way out was not moved: %v", err)
	}
	return c.followNetwork(generation) && err == nil
}

// rebindSession reads the session and its server at each try, a live change of server moves both.
func (c *xrayController) rebindSession() error {
	c.mutex.Lock()
	session, endpoint := c.session, c.endpoint
	c.mutex.Unlock()
	if session == nil {
		return nil
	}
	return session.Rebind(endpoint)
}

// followNetwork moves the core's rule, the routes past the adapter and the
// permits to the network. It answers false where the network would not read.
func (c *xrayController) followNetwork(generation int) bool {
	physical, running, read := c.networkNow()
	if !running {
		return true
	}
	if !read {
		return false
	}
	c.layLocalRoutes(generation, physical)

	c.mutex.Lock()
	permits, previous := c.permits, c.granted
	c.mutex.Unlock()
	granted := permits.on(physical)
	if !permits.followsNetwork() || slices.Equal(granted, previous) {
		return true
	}
	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		return true
	}
	c.granted = granted
	c.mutex.Unlock()
	if c.OnBypassPermits != nil {
		c.OnBypassPermits(granted)
	}
	return true
}

// oweMove follows the network again until all of the session has: the failed
// half said nothing about where the machine stands.
func (c *xrayController) oweMove(generation int) {
	c.owedMove.owe(func() bool {
		return c.followMove(generation)
	}, func() {
		logging.Printf("xray: the session follows the network again")
	}, func() bool { return c.current(generation) })
}

// layLocalRoutes lays the networks of [Physical.LocalRoutes] whose gateway an
// adapter of [physical] stands near. The set moves only by its difference.
func (c *xrayController) layLocalRoutes(generation int, physical route.Physical) {
	if len(physical.LocalRoutes) == 0 {
		return
	}
	c.laying.Lock()
	whole := c.layReachable(generation, physical)
	c.laying.Unlock()
	if !whole {
		c.oweLocalRoutes(generation)
	}
	c.noteUnreachable(generation, physical)
}

// layReachable answers whether the set stands, or is no longer this session's.
func (c *xrayController) layReachable(generation int, physical route.Physical) bool {
	lay := c.layRoutesPast
	if lay == nil {
		lay = c.bypass.Lay
	}
	_, _, err := lay(physical, physical.ReachableLocalNetworks(), func() bool { return c.current(generation) })
	if errors.Is(err, route.ErrSessionEnded) {
		return true
	}
	if err != nil {
		logging.Printf("xray: the networks behind a gateway of the local network did not all go in: %v", err)
		return false
	}
	return true
}

// oweLocalRoutes lays the set again on the network as it is at each try.
// Never called under [xrayController.laying], which a retry takes under the
// debt's mutex.
func (c *xrayController) oweLocalRoutes(generation int) {
	current := func() bool { return c.current(generation) }
	c.owedLocal.owe(func() bool {
		c.laying.Lock()
		physical, running, read := c.networkNow()
		if !read {
			c.laying.Unlock()
			return false
		}
		whole := !running || len(physical.LocalRoutes) == 0 || c.layReachable(generation, physical)
		c.laying.Unlock()
		if running {
			c.noteUnreachable(generation, physical)
		}
		return whole
	}, func() {
		logging.Printf("xray: the networks behind a gateway of the local network are all laid now")
	}, current)
}

// networkNow reads the network under the running session as a move does,
// answering whether a session runs and whether the network read.
func (c *xrayController) networkNow() (physical route.Physical, running, read bool) {
	if c.readNetwork != nil {
		physical, read = c.readNetwork()
		return physical, true, read
	}
	c.mutex.Lock()
	session, permits := c.session, c.permits
	c.mutex.Unlock()
	if session == nil {
		return route.Physical{}, false, true
	}
	physical, read = followNetwork(session.AdapterLUID(), permits.routes)
	return physical, true, read
}

// noteUnreachable reports the gateways no adapter of [physical] stands near,
// once per change.
func (c *xrayController) noteUnreachable(generation int, physical route.Physical) {
	unreachable := physical.UnreachableGateways()
	c.mutex.Lock()
	if c.generation != generation || slices.Equal(c.unreachable, unreachable) {
		c.mutex.Unlock()
		return
	}
	c.unreachable = unreachable
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()
	logGateways(unreachable)
	c.emitState(snapshot)
}

// routesLeft is how many of the routes past the adapter would not be taken
// back yet.
func (c *xrayController) routesLeft() int { return c.bypass.Pending() }

// followNetwork reads the subnets under [tunnel] and hands the core's rule for
// the followed local networks them and the networks of [routes] whose gateway
// one of them holds.
func followNetwork(tunnel uint64, routes []route.LocalRoute) (route.Physical, bool) {
	physical, err := route.Connected(tunnel)
	return handSubnets(physical, err, routes, xray.SetConnectedSubnets)
}

// handSubnets answers false for subnets that would not read, and the core
// keeps those it holds: the failed read said nothing about the network.
func handSubnets(
	physical route.Physical, err error, routes []route.LocalRoute, hand func([]netip.Prefix),
) (route.Physical, bool) {
	if err != nil {
		logging.Printf("xray: the subnets of the network were not read, the core keeps those it holds: %v", err)
		return route.Physical{}, false
	}
	physical = physical.WithLocalRoutes(routes)
	hand(slices.Concat(physical.ConnectedPrefixes(), physical.ReachableLocalNetworks()))
	return physical, true
}

// startNetwork hands a core about to start the subnets under no tunnel. Unread,
// it holds none, as the last session's are not this network's.
func startNetwork(routes []route.LocalRoute) bool {
	if _, read := followNetwork(0, routes); read {
		return true
	}
	xray.SetConnectedSubnets(nil)
	return false
}

// roams answers false: a suspend kills the core's TCP connections and its pinned
// uplink silently.
func (c *xrayController) roams() bool { return false }

func (c *xrayController) raiseBeside(luid uint64) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.beside = luid
}

// The core blocks nothing of its own.
func (c *xrayController) admitBeside() (func(), error) { return func() {}, nil }
func (c *xrayController) standAlone()                  {}

// No band to hop inside: the entrance is TCP, usually 443.
func (c *xrayController) setHopPlan(wgextras.HopPlan) {}

// No cover for XRay: cover relies on a stock server answering echoes inside the tunnel.
func (c *xrayController) setCoverPlan(TrafficCover) {}

// serverEndpoint is the address the config's host resolved to at parse time.
func (c *xrayController) serverEndpoint() netip.Addr {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.endpoint
}

// serverEndpoints are every server a balancer of the config picks among.
func (c *xrayController) serverEndpoints() []netip.Addr {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.endpoints
}

func (c *xrayController) explainRoute(name string, addresses []netip.Addr) (RouteAnswer, error) {
	c.mutex.Lock()
	session := c.session
	c.mutex.Unlock()
	if session == nil {
		return RouteAnswer{}, ErrNoRouteAnswer
	}
	routes, err := session.Explain(name, addresses)
	if err != nil {
		return RouteAnswer{}, ErrNoRouteAnswer
	}
	return RouteAnswer{Engine: "xray", Explanations: routes}, nil
}

// parseXray reads an XRay config for the attempt [ctx], asking again for a
// server name that did not resolve as [serverAddress] does. A config that cannot
// run is not read again.
func parseXray(ctx context.Context, raw []byte, params xray.Params, pause time.Duration) (*xray.Config, error) {
	params.Context = ctx
	params.Answering = answeringAddressIn(raw)
	for attempt := 1; ; attempt++ {
		config, err := xray.Parse(raw, params)
		if !errors.Is(err, xray.ErrUnresolved) || attempt == serverTries || ctx.Err() != nil {
			return config, err
		}
		logging.Printf("xray: the server's name did not resolve, asking again in %v", pause)
		wait := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			wait.Stop()
			return nil, err
		case <-wait.C:
		}
	}
}

func (c *xrayController) Start(ctx context.Context, raw []byte) error {
	hop, err := xrayHopFrom(ctx, raw)
	if err != nil {
		logging.Printf("xray: %v", err)
		return err
	}
	config, err := parseXray(ctx, raw, xray.Params{ThroughEntry: hop != nil}, serverPause)
	if err != nil {
		if errors.Is(err, xray.ErrInvalidConfig) {
			return ErrInvalidConfig
		}
		if errors.Is(err, xray.ErrUnresolved) {
			return ErrServerUnresolved
		}
		logging.Printf("xray: %v", err)
		return failedAt(StageConfig, ErrStartFailed, err)
	}
	if c.OnServerResolved != nil {
		c.OnServerResolved()
	}
	config.Hop, config.HopIdentity = hop, entryBlockOf(raw)
	c.mutex.Lock()
	config.Beside = c.beside
	c.mutex.Unlock()

	routes, err := xrayIncludedRoutes(raw, config.DNS)
	if err != nil {
		logging.Printf("xray: %v", err)
		return err
	}
	if len(routes) > 0 {
		config.Routes = routes
		config.RouteMetric = fallbackRouteMetric
	}
	permits := xrayBypass(raw)
	config.LocalRoutes = permits.routes
	begun, ok := c.begin(func() {
		c.endpoint = config.Endpoint
		c.endpoints = config.Endpoints
		c.routes = config.Routes
		c.permits = permits
	})
	if !ok {
		return ErrAlreadyRunning
	}

	c.raise(begun, c.fail, func() { c.run(begun.generation, config, permits, begun.stop) })
	return nil
}

// run raises the session off the caller's goroutine: the adapter can take seconds
// to register.
func (c *xrayController) run(generation int, config *xray.Config, permits xrayPermits, stop chan struct{}) {
	defer func() {
		if reason := recover(); reason != nil {
			logging.ReportPanic("the XRay tunnel", reason)
			c.fail(generation, failedAt(StagePanic, ErrStartFailed, nil))
		}
	}()

	// Before the core takes a flow: the last session's subnets are not this network's.
	startNetwork(permits.routes)
	session, err := xray.Start(config)
	if err != nil {
		logging.Printf("xray: %v", err)
		c.fail(generation, failedAt(StageEngine, reasonOf(err), err))
		return
	}
	physical, read := followNetwork(session.AdapterLUID(), permits.routes)
	granted := permits.on(physical)
	if !c.raised(generation, func() {
		c.session = session
		c.granted = granted
	}) {
		session.Close()
		return
	}

	// Start waited for the adapter, so the kill switch and the driver hear at once.
	if c.OnAdapterReady != nil {
		c.OnAdapterReady(session.AdapterLUID(), granted)
	}
	c.layLocalRoutes(generation, physical)
	if !read || !session.NetworkRead() {
		c.oweMove(generation)
	}

	c.report(generation, session, stop)
}

// xrayCounters is what the report loop reads off a running session.
type xrayCounters interface {
	Statistics() (route.Counters, error)
	RemoteTraffic() (route.Counters, error)
	TunnelTraffic() (route.Counters, error)
	SelectorTraffic() (route.Counters, error)
	Answers(ctx context.Context) bool
}

// xrayMissedReadings is how many readings in a row may fail before the session
// is taken for gone: one IP Helper refusal is no lost adapter.
const xrayMissedReadings = 5

// report reads the adapter's counters once a second. A reading of an adapter or
// a core that is gone ends the session. One that merely failed skips its sample.
func (c *xrayController) report(generation int, session xrayCounters, stop chan struct{}) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	missed := 0
	var peer liveness
	var supply starvation
	// doubted holds a probe that went unanswered until the quiet ends.
	doubted := false
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			// Checked before the counters, so a stopped session sends no last sample.
			if !c.current(generation) {
				return
			}

			read, err := readXrayCounters(session)
			if err != nil {
				missed++
				if lostXraySession(err) || missed == xrayMissedReadings {
					logging.Printf("xray: the session stopped answering after %d readings: %v", missed, err)
					c.fail(generation, failedAt(StageEngineSilent, ErrStartFailed, err))
					return
				}
				logging.Printf("xray: a reading of the session failed, its sample is skipped: %v", err)
				continue
			}
			missed = 0
			// Received is what a server sent, not what tun2socks answers applications itself.
			c.sample(Statistics{
				ReceivedBytes:         read.remote.ReceivedBytes,
				SentBytes:             read.adapter.SentBytes,
				SelectorReceivedBytes: read.selectors.ReceivedBytes,
				SelectorSentBytes:     read.selectors.SentBytes,
				PostQuantum:           xray.PostQuantum(),
			})
			// A selector's server answers for itself alone.
			heard := route.Counters{SentBytes: read.adapter.SentBytes, ReceivedBytes: read.tunnel.ReceivedBytes}
			now := time.Now()
			gone := peer.gone(heard, now)
			starved := supply.starved(heard, now)
			if (gone || starved) && !doubted {
				if answersThrough(session) {
					logging.Printf("xray: the counters read quiet, yet the server answered through the session")
					peer.answered()
					supply.answered(now)
					gone, starved = false, false
				} else {
					doubted = true
				}
			}
			if !gone && !starved {
				doubted = false
			}
			if gone || starved {
				c.noteState(generation, StateReconnecting, starved)
			} else {
				c.noteState(generation, StateConnected, false)
			}
		}
	}
}

type xrayReading struct{ adapter, remote, tunnel, selectors route.Counters }

func readXrayCounters(session xrayCounters) (read xrayReading, err error) {
	if read.adapter, err = session.Statistics(); err != nil {
		return read, fmt.Errorf("the adapter: %w", err)
	}
	// Read after the whole, so traffic between the readings is not counted as the session's own.
	if read.remote, err = session.RemoteTraffic(); err == nil {
		read.selectors, err = session.SelectorTraffic()
	}
	if err == nil {
		read.tunnel, err = session.TunnelTraffic()
	}
	if err != nil {
		return read, fmt.Errorf("the core: %w", err)
	}
	return read, nil
}

// lostXraySession is a reading that found the adapter or the core gone rather
// than one that failed.
func lostXraySession(err error) bool {
	return errors.Is(err, xray.ErrAdapterFailed) || errors.Is(err, route.ErrInterfaceGone)
}

// answerProbeTimeout is short of what a server answering in scraps needs for the
// page's TLS handshake.
const answerProbeTimeout = 5 * time.Second

func answersThrough(session xrayCounters) bool {
	ctx, cancel := context.WithTimeout(context.Background(), answerProbeTimeout)
	defer cancel()
	return session.Answers(ctx)
}

func (c *xrayController) Stop() {
	take, release := c.letGo()
	c.takeDown(take, release, c.down)
}

// letGo is what a stop and a failure both do with the session: take it under
// the mutex, and close it outside.
func (c *xrayController) letGo() (take, release func()) {
	var session *xray.Session
	return func() { session, c.session = c.session, nil },
		func() {
			if session != nil {
				session.Close()
			}
		}
}

// Reset takes back the routes past the adapter a crash left.
func (c *xrayController) Reset() { c.bypass.ClearLeftover() }

func (c *xrayController) fail(generation int, reason error) {
	take, release := c.letGo()
	c.inProcessSession.fail(generation, reason, take, release, c.down)
}

func (c *xrayController) down() {
	c.bypass.Clear()
	c.settle(StateDisconnected, func() {
		c.endpoint = netip.Addr{}
		c.endpoints = nil
		c.routes = nil
		c.permits = xrayPermits{}
		c.granted = nil
		c.unreachable = nil
	})
}

// reasonOf keeps an adapter failure apart: unless Windows names a cause, it usually
// means another VPN holds the adapter.
func reasonOf(err error) error {
	if errors.Is(err, route.ErrTablesTaken) {
		return ErrRoutingConflict
	}
	if errors.Is(err, xray.ErrAdapterFailed) {
		return adapterRefusal(err)
	}
	return ErrStartFailed
}
