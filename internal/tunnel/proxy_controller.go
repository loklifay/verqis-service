package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/proxy"
	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"

	"verqis.local/netkit/proxyport"
	"verqis.local/wgextras"
)

// ErrProxyRefused is a proxy session asked for under the kill switch, which
// would have no tunnel to permit.
var ErrProxyRefused = errors.New("the kill switch is on, and the proxy mode has no tunnel for it to permit")

// proxyController is the session that is a port: it changes nothing on the
// machine and needs no elevation. The session mechanics are [inProcessSession],
// shared with XRay.
type proxyController struct {
	inProcessSession

	// OnClients says the number of callers in a snapshot moved under the same state.
	OnClients func()

	// Exactly one of core (XRay listens itself) and engine (userspace stack) is set.
	core   *xray.Core
	engine *proxyEngine
	server *proxy.Server

	// table names the rule behind a prefix the listener's policy answered with.
	table routeTable

	// policyOn is the listener's policy on a network, followed by connected-only local networks.
	policyOn func(route.Physical) proxy.Policy

	// coreRoutes are the core's local routes, laid nowhere in the proxy mode.
	coreRoutes []route.LocalRoute

	// readPhysical reads the network under the port, replaced by tests.
	readPhysical    func(exclude uint64) (route.Physical, error)
	owedNetworkRead layDebt
	// following keeps a late reading of the network from landing over a later one.
	following sync.Mutex

	listening netip.AddrPort
	shared    bool
	endpoint  netip.Addr
	endpoints []netip.Addr

	// guests are let in again when the service raises the session itself.
	guests []proxyport.Guest
	// endedGuests is the generation whose guests are not let in again.
	endedGuests int
}

func newProxyController() *proxyController {
	controller := &proxyController{
		inProcessSession: inProcessSession{state: StateDisconnected, Name: "proxy"},
		readPhysical:     route.PhysicalInterface,
	}
	controller.Describe = controller.describeLocked
	return controller
}

// No adapter: nothing for the kill switch or the driver.
func (c *proxyController) adapterLUID() uint64 { return 0 }

// A port carries no rule destinations: nothing is routed.
func (c *proxyController) ruleDestinations() []netip.Prefix { return nil }

func (c *proxyController) killSwitchState() killswitch.TunnelState {
	return killswitch.TunnelState{}
}

// Name rules act inside the listener on each flow's own name, no resolver is watched.
func (c *proxyController) resolverActivity() dnsroute.Activity {
	return dnsroute.Activity{}
}

func (c *proxyController) resolverCounts() dnsroute.Counts { return dnsroute.Counts{} }

func (c *proxyController) handshakeHistory() HandshakeHistory { return HandshakeHistory{} }

// Each flow is dialled over the current network, so only the followed local
// networks move with it. A network that would not read changes nothing and is read again.
func (c *proxyController) rebindToNetwork() {
	if generation, read := c.followNetwork(); !read {
		c.oweNetworkRead(generation)
	}
}

// followNetwork moves the core's rule and the listener's policy to the
// network, false where the network would not read.
func (c *proxyController) followNetwork() (int, bool) {
	c.following.Lock()
	defer c.following.Unlock()
	c.mutex.Lock()
	core, coreRoutes := c.core, c.coreRoutes
	c.mutex.Unlock()
	coreRead := true
	if core != nil {
		_, coreRead = followNetwork(0, coreRoutes)
	}
	generation, read := c.followPolicy()
	return generation, read && coreRead
}

// oweNetworkRead reads the network again until it reads: the failed read said
// nothing about where the machine stands.
func (c *proxyController) oweNetworkRead(generation int) {
	c.owedNetworkRead.owe(func() bool {
		_, read := c.followNetwork()
		return read
	}, func() {
		logging.Printf("proxy: the network reads again")
	}, func() bool { return c.current(generation) })
}

// followPolicy moves the listener's policy to the network, false where the
// network would not read.
func (c *proxyController) followPolicy() (int, bool) {
	c.mutex.Lock()
	server, policyOn, table := c.server, c.policyOn, c.table
	generation := c.generation
	c.mutex.Unlock()
	if server == nil || policyOn == nil || !table.routing.followsNetwork() {
		return generation, true
	}
	physical, err := c.readPhysical(0)
	switch {
	case errors.Is(err, route.ErrNoGateway):
		logging.Printf("proxy: nothing leaves this machine any more")
	case err != nil:
		logging.Printf("proxy: the network would not read, the local networks stay as they are: %v", err)
		return generation, false
	case physical.Unread != 0:
		logging.Printf("proxy: parts %04b of the network would not read, the local networks stay as they are", physical.Unread)
		return generation, false
	}
	followed := followedLocalNetworks(table.routing, physical)
	if slices.Equal(followed, table.followed) {
		return generation, true
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.generation != generation || c.server != server {
		return generation, true
	}
	server.SetPolicy(policyOn(physical))
	c.table.followed = followed
	return generation, true
}

// roams answers false: the core does not recover by itself, and the session
// does not know which engine it holds.
func (c *proxyController) roams() bool { return false }

// Neither applies to a port session.
func (c *proxyController) setHopPlan(wgextras.HopPlan) {}
func (c *proxyController) setCoverPlan(TrafficCover)   {}

// The WireGuard port is explained through the policy it decides by.
func (c *proxyController) explainRoute(name string, addresses []netip.Addr) (RouteAnswer, error) {
	c.mutex.Lock()
	core, server, table := c.core, c.server, c.table
	var policy proxy.Policy
	if server != nil {
		policy = server.CurrentPolicy()
	}
	c.mutex.Unlock()
	if server != nil {
		return table.explainPort(policy, name, addresses, countriesOf(table.routing.Countries)), nil
	}
	if core == nil {
		return RouteAnswer{}, ErrNoRouteAnswer
	}
	routes, err := core.Explain(name, addresses)
	if err != nil {
		return RouteAnswer{}, ErrNoRouteAnswer
	}
	return RouteAnswer{Engine: "xray", Explanations: routes}, nil
}

// A port is never raised beside a session nor hands one over.
func (c *proxyController) raiseBeside(uint64)           {}
func (c *proxyController) admitBeside() (func(), error) { return func() {}, nil }
func (c *proxyController) standAlone()                  {}

func (c *proxyController) serverEndpoint() netip.Addr {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.endpoint
}

func (c *proxyController) serverEndpoints() []netip.Addr {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.endpoints
}

// describeLocked is what a snapshot of this backend carries beside the state:
// where the port is, and whether anything but this machine can reach it.
func (c *proxyController) describeLocked(snapshot *Snapshot) {
	if !c.listening.IsValid() {
		return
	}
	snapshot.Proxy = ProxyState{Listening: c.listening, Shared: c.shared, Clients: -1}
	if c.server != nil {
		snapshot.Proxy.Clients = c.server.Clients()
		if c.shared {
			snapshot.Proxy.Guests = append([]proxyport.GuestStatus{}, c.server.Guests()...)
		}
	}
	if c.shared {
		snapshot.Proxy.Reachable = ReachableAddresses()
	}
}

func (c *proxyController) Start(_ context.Context, raw []byte) error {
	profile := ProxySessionFrom(raw)
	if !profile.Wanted() {
		return ErrInvalidConfig
	}
	protocol, err := ProtocolOf(raw)
	if err != nil {
		return err
	}

	begun, ok := c.begin(func() {
		c.listening = netip.AddrPort{}
		c.shared = profile.Shared()
	})
	if !ok {
		return ErrAlreadyRunning
	}

	c.raise(begun, c.fail, func() { c.run(begun, protocol, profile, raw) })
	return nil
}

func (c *proxyController) run(begun attempt, protocol string, profile ProxySession, raw []byte) {
	generation := begun.generation
	defer func() {
		if reason := recover(); reason != nil {
			logging.ReportPanic("the proxy session", reason)
			c.fail(generation, failedAt(StagePanic, ErrStartFailed, nil))
		}
	}()

	if err := listenable(profile.Listen()); err != nil {
		logging.Printf("proxy: %v", err)
		c.fail(generation, ErrPortUnavailable)
		return
	}

	var err error
	switch protocol {
	case protocolXray, protocolSSXray:
		err = c.raiseCore(begun.ctx, generation, profile, raw)
	case protocolAwg, protocolWireGuard:
		err = c.raiseListener(begun.ctx, generation, profile, raw)
	default:
		err = ErrInvalidConfig
	}
	if err != nil {
		logging.Printf("proxy: %v", err)
		c.fail(generation, failedAt(StageEngine, err, err))
		return
	}
	c.report(generation, begun.stop)
}

// raiseCore is the XRay half: the core's password-protected SOCKS port is the whole
// mode, and the rules act inside the core as they would in the tunnel.
func (c *proxyController) raiseCore(ctx context.Context, generation int, profile ProxySession, raw []byte) error {
	listen := profile.Listen()
	hop, err := xrayHopFrom(ctx, raw)
	if err != nil {
		logging.Printf("proxy: %v", err)
		return err
	}
	config, err := parseXray(ctx, raw, xray.Params{ThroughEntry: hop != nil, Inbound: &xray.Inbound{
		Listen:   listen.Addr(),
		Port:     int(listen.Port()),
		User:     profile.User,
		Password: profile.Password,
	}}, serverPause)
	if err != nil {
		if errors.Is(err, xray.ErrInvalidConfig) {
			return ErrInvalidConfig
		}
		if errors.Is(err, xray.ErrUnresolved) {
			return ErrServerUnresolved
		}
		logging.Printf("proxy: %v", err)
		return ErrStartFailed
	}
	config.Hop = hop
	routes := xrayLocalRoutes(raw)
	read := startNetwork(routes)
	core, err := xray.StartCore(config)
	if err != nil {
		logging.Printf("proxy: %v", err)
		return ErrStartFailed
	}

	if !c.raised(generation, func() {
		c.core = core
		c.coreRoutes = routes
		c.endpoint = config.Endpoint
		c.endpoints = config.Endpoints
		c.listening = listen
	}) {
		core.Close()
		return nil
	}
	if !read {
		c.oweNetworkRead(generation)
	}
	return nil
}

// raiseListener is the WireGuard half: a userspace stack with our SOCKS5 server
// over its dialer, deciding flows by the same policy.
func (c *proxyController) raiseListener(ctx context.Context, generation int, profile ProxySession, raw []byte) error {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return ErrInvalidConfig
	}
	config, err := wgConfigOf(document)
	if err != nil {
		return ErrInvalidConfig
	}
	entry, err := entryOf(document)
	if err != nil {
		return ErrInvalidConfig
	}
	physical, read := c.networkAtStart()
	plan, err := proxyPlanOf(document, profile.Rules)
	if err != nil {
		return err
	}
	policy, table := plan.policyOn(physical), plan.table
	if profile.Rules {
		table.followed = followedLocalNetworks(table.routing, physical)
	}
	if err := resolveSession(ctx, config, entry, serverResolversOf(document)); err != nil {
		return err
	}
	// The engine's own datagrams leave for this address, which a capture must skip.
	endpoint := endpointOf(config).Addr()
	if entry != nil {
		endpoint = entry.server()
	}
	engine, err := startProxyEngine(config, entry)
	if err != nil {
		return err
	}

	server := &proxy.Server{
		Port: proxyport.Port{
			Listen:   profile.Listen(),
			User:     profile.User,
			Password: profile.Password,
			Log:      proxyLog,
			Own:      interfaceAddressesOf(config),
			OnLink:   onLink,
		},
		Policy: policy,
		Tunnel: engine.Way(),
		Bypass: proxy.Direct{},
	}
	if err = server.Start(); err != nil {
		engine.Close()
		if errors.Is(err, proxy.ErrNoPassword) {
			return ErrInvalidConfig
		}
		logging.Printf("proxy: the port did not open: %v", err)
		return ErrPortUnavailable
	}

	if !c.raised(generation, func() {
		c.engine = engine
		c.server = server
		c.endpoint = endpoint
		c.table = table
		c.policyOn = plan.policyOn
		c.listening = server.Address()
		c.readmitGuestsLocked()
	}) {
		releasePieces(nil, engine, server)
		return nil
	}
	if !read {
		c.oweNetworkRead(generation)
	}
	return nil
}

// networkAtStart reads the network the port opens on, false where it would not
// read: the connected-only local networks stay in the tunnel until it does.
func (c *proxyController) networkAtStart() (route.Physical, bool) {
	physical, err := c.readPhysical(0)
	switch {
	case errors.Is(err, route.ErrNoGateway):
		logging.Printf("proxy: the connected-only local networks stay in the tunnel, nothing leaves this machine")
	case err != nil:
		logging.Printf("proxy: the network would not read, the connected-only local networks stay in the tunnel: %v", err)
		return route.Physical{}, false
	case physical.Unread != 0:
		logging.Printf("proxy: parts %04b of the network would not read, the connected-only local networks stay in the tunnel", physical.Unread)
		return physical, false
	}
	return physical, true
}

// listenable tries the port before either engine starts, so a taken port is
// reported as such rather than in the core's words.
func listenable(address netip.AddrPort) error {
	listener, err := net.Listen("tcp", address.String())
	if err != nil {
		return err
	}
	return listener.Close()
}

// report sends the port's counters once a second: the core's own or the listener's.
func (c *proxyController) report(generation int, stop chan struct{}) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var peer liveness
	var supply starvation
	clients := 0
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			c.mutex.Lock()
			if c.generation != generation {
				c.mutex.Unlock()
				return
			}
			core, engine, server := c.core, c.engine, c.server
			c.mutex.Unlock()

			statistics, busy := proxyStatistics(core, engine, server)
			c.sample(statistics)
			now := time.Now()
			silent := silentSession(&peer, engine, busy, now)
			starved := core != nil && supply.starved(countersOf(statistics), now)
			if silent || starved {
				c.noteState(generation, StateReconnecting, starved)
			} else {
				c.noteState(generation, StateConnected, false)
			}
			if server == nil {
				continue
			}
			if held := server.Clients(); held != clients {
				clients = held
				if c.OnClients != nil {
					c.OnClients()
				}
			}
		}
	}
}

// proxyStatistics are what the window and the fallback judge the far end by:
// both sides of the server alone. busy is what the port carried, which the
// silence of a WireGuard session is first judged by.
func proxyStatistics(core *xray.Core, engine *proxyEngine, server *proxy.Server) (statistics, busy Statistics) {
	switch {
	case core != nil:
		statistics.SentBytes = core.Offered()
		_, statistics.ReceivedBytes = core.RemoteTraffic()
		statistics.PostQuantum = xray.PostQuantum()
		return statistics, statistics
	case engine != nil && server != nil:
		volume := server.Volume()
		return engine.Statistics(), Statistics{SentBytes: volume.Sent, ReceivedBytes: volume.Received}
	}
	return Statistics{}, Statistics{}
}

// silentSession answers whether the far end stopped answering, judged by the
// counters while the port is busy. For WireGuard a recent handshake settles it.
func silentSession(
	peer *liveness, engine *proxyEngine, counted Statistics, now time.Time,
) bool {
	quiet := peer.gone(countersOf(counted), now)
	if !quiet || engine == nil {
		return quiet
	}
	handshake := engine.LastHandshake()
	return handshake.IsZero() || now.Sub(handshake) > answerGrace
}

func countersOf(counted Statistics) route.Counters {
	return route.Counters{
		ReceivedBytes: counted.ReceivedBytes,
		SentBytes:     counted.SentBytes,
	}
}

func (c *proxyController) Stop() {
	take, release := c.letGo()
	c.takeDown(take, release, c.down)
}

// letGo is what a stop and a failure both do with the pieces: take them under
// the mutex, and close them outside.
func (c *proxyController) letGo() (take, release func()) {
	var core *xray.Core
	var engine *proxyEngine
	var server *proxy.Server
	return func() {
			core, engine, server = c.core, c.engine, c.server
			c.core, c.engine, c.server = nil, nil, nil
			c.policyOn, c.coreRoutes = nil, nil
		},
		func() { releasePieces(core, engine, server) }
}

// releasePieces closes the port first, so nothing new reaches an engine going away.
func releasePieces(core *xray.Core, engine *proxyEngine, server *proxy.Server) {
	if server != nil {
		server.Close()
	}
	if engine != nil {
		engine.Close()
	}
	if core != nil {
		core.Close()
	}
}

// Reset has nothing to clean: a proxy session dies with its process.
func (c *proxyController) Reset() {}

func (c *proxyController) fail(generation int, reason error) {
	take, release := c.letGo()
	c.inProcessSession.fail(generation, reason, take, release, c.down)
}

func (c *proxyController) down() {
	c.settle(StateDisconnected, func() {
		c.endpoint = netip.Addr{}
		c.endpoints = nil
		c.listening = netip.AddrPort{}
	})
}
