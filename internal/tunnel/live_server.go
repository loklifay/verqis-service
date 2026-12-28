package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"

	"verqis.local/wgextras"
)

// takeServer moves a session onto another server under the same adapter: peer,
// keys and obfuscation through UAPI, then the adapter and what the session lays
// around its server. A session shaped otherwise waits for a start.
func (c *Controller) takeServer(raw []byte) (bool, error) {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return false, ErrInvalidConfig
	}
	next, err := wgConfigOf(document)
	if err != nil {
		return false, err
	}
	routing, err := routingWithCountriesOf(document)
	if err != nil {
		return false, err
	}
	entry, err := entryOf(document)
	if err != nil {
		return false, nil
	}
	change := swap{
		next: next, routing: routing, entry: entry,
		sessionExtras: sessionExtrasOf(document, routing),
	}

	c.mutex.Lock()
	generation, running, own, settled := c.generation, c.routing, c.ownFilters, c.settled
	ctx := c.attemptLocked(generation)
	beside := c.postQuantumPlan.Wanted() || c.coverProfile.Plan.Valid() ||
		change.postQuantum.Wanted() || change.cover.Plan.Valid()
	change.wasHop = c.hopPlan
	c.mutex.Unlock()
	current := c.carrier.current()
	// Routes, a resolver, cover and an exchange still going in are the old server's.
	if current == nil || !followsServer(running, routing) ||
		!(settled || plainRouting(running) && !beside) {
		return false, nil
	}
	takes, moves := c.carrier.takes(next, entry)
	if !takes || !sameShape(current, next) {
		return false, nil
	}
	change.moves = moves
	// Before the lock: a slow resolver must not hold a stop. An entry that stays is resolved already.
	moving := entry
	if !moves {
		moving = nil
	}
	if err := resolveSession(ctx, next, moving, change.resolvers); err != nil {
		logging.Printf("the other server did not resolve, the session stays: %v", err)
		return false, nil
	}
	if change.was, err = current.ToUAPI(); err != nil {
		return false, nil
	}
	if change.lines, err = next.ToUAPI(); err != nil || !keepsInterfaceKeys(change.was, change.lines) {
		return false, nil
	}

	// Ours first, where the tunnel service's filters come off with its config.
	lifted := own && !restrictsTraffic(next)
	if lifted {
		c.noteOwnFilters(generation, false)
	}
	taken, err := c.swapServer(generation, change)
	if !taken || err != nil {
		if lifted {
			c.noteOwnFilters(generation, true)
		}
		return taken, err
	}
	c.carryAround(generation, running, routing, current, next)
	c.oweGuessedSize(generation)
	return true, nil
}

// takeSize gives the session the size [raw] names and nothing else. False
// leaves it to [Controller.takeServer].
func (c *Controller) takeSize(raw []byte) (bool, error) {
	next, err := FromClientJSON(raw)
	if err != nil {
		return false, err
	}
	c.mutex.Lock()
	generation := c.generation
	c.mutex.Unlock()
	taken, err := c.resize(generation, next.Interface.MTU)
	if taken {
		c.oweGuessedSize(generation)
	}
	return taken, err
}

func (c *Controller) resize(generation int, mtu uint16) (bool, error) {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	if !c.current(generation) {
		return false, nil
	}
	taken, err := c.carrier.resize(mtu)
	if taken {
		c.capCover()
	}
	return taken, err
}

// errNotPutBack is a server change that failed and could not be undone: the
// session runs part on each server.
var errNotPutBack = errors.New("the running server could not be put back")

// swap is a server change [Controller.swapServer] performs.
type swap struct {
	next       *wgConfig
	routing    NameRouting
	entry      *Entry
	moves      bool
	was, lines string

	sessionExtras
	wasHop wgextras.HopPlan
}

// swapServer gives the engine the new peer and the adapter its shape under the
// lifecycle lock, putting the old peer back where that fails.
func (c *Controller) swapServer(generation int, change swap) (bool, error) {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	if !c.current(generation) {
		return false, nil
	}
	entered := func(bool) {}
	if change.moves {
		var err error
		if entered, err = c.carrier.enter(change.next, change.entry); err != nil {
			logging.Printf("the other first hop did not rise, the session stays: %v", err)
			return false, nil
		}
	}
	// Before the new peer: the old exchange and the old hop band must not reach it.
	negotiating := c.stopPostQuantum()
	c.hopper.Reset()
	c.hopper.SetPlan(change.hop)
	engine := c.liveEngine(generation)
	swapped := time.Now()
	failed := func(reset bool, err error) (bool, error) {
		entered(false)
		// The old peer comes back on its installation keys.
		if reset || negotiating {
			if again := engine.Set(change.was); again != nil {
				err = errors.Join(err, fmt.Errorf("%w: peer: %w", errNotPutBack, again))
			}
		}
		c.hopper.Reset()
		c.hopper.SetPlan(change.wasHop)
		if negotiating {
			c.renegotiate(generation, time.Now())
		}
		return false, err
	}
	if err := engine.Set(change.lines); err != nil {
		// Only a change the engine never took leaves it on the old server for sure.
		return failed(change.moves || !errors.Is(err, errUAPIUnanswered), err)
	}
	entry := c.entryOf(change)
	if err := c.carrier.reshape(change.next, entry); err != nil {
		return failed(true, err)
	}
	entered(true)

	installation, _ := installationOf(change.next)
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.generation != generation {
		return false, nil
	}
	c.routing = change.routing
	c.table = change.table
	c.serverResolvers = change.resolvers
	c.installation = installation
	c.postQuantumPlan = change.postQuantum
	c.hopPlan = change.hop
	c.coverProfile = change.cover
	c.endpoint = endpointOf(change.next)
	c.ownFilters = restrictsTraffic(change.next)
	if change.moves {
		c.entry, c.entryServer = change.entry, change.entry.server()
	}
	// The new peer's silence counts from its first set, as after a wake.
	c.awake = swapped
	return true, nil
}

// entryOf is the hop the session runs inside once [change] is taken: the
// running one, unless the change moves it.
func (c *Controller) entryOf(change swap) *Entry {
	if change.moves {
		return change.entry
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.entry
}

func (c *Controller) raiseBeside(luid uint64) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.beside = luid
}

// admitBeside hands the kill switch the session before the tunnel service takes
// its block off: the block would cut the other engine off as it rises.
func (c *Controller) admitBeside() (func(), error) {
	c.mutex.Lock()
	generation, own := c.generation, c.ownFilters
	c.mutex.Unlock()
	if !own {
		return func() {}, nil
	}
	c.noteOwnFilters(generation, false)
	if err := c.carrier.open(); err != nil {
		c.noteOwnFilters(generation, true)
		return nil, err
	}
	return func() {
		if err := c.carrier.restrict(); err != nil {
			logging.Printf("the tunnel service stays without its block, the kill switch holds: %v", err)
			return
		}
		c.noteOwnFilters(generation, true)
	}, nil
}

// standAlone puts in the block the session was raised without beside the other
// engine's. On failure the kill switch keeps holding.
func (c *Controller) standAlone() {
	c.mutex.Lock()
	opened := c.openBeside
	c.openBeside = false
	c.mutex.Unlock()
	if !opened {
		return
	}
	if err := c.carrier.restrict(); err != nil {
		logging.Printf("the tunnel service stays without its block, the kill switch holds: %v", err)
		return
	}
	c.mutex.Lock()
	c.ownFilters = true
	c.mutex.Unlock()
}

// noteOwnFilters tells the kill switch whether the tunnel service's filters
// stand beside the tunnel.
func (c *Controller) noteOwnFilters(generation int, own bool) {
	c.mutex.Lock()
	if c.generation != generation || c.ownFilters == own {
		c.mutex.Unlock()
		return
	}
	c.ownFilters = own
	luid, routing, physical := c.luid, c.routing, c.physical
	c.mutex.Unlock()
	c.noteAdapter(generation, luid, bypassPermits(routing, physical))
}

// carryAround moves what the session lays around its server and runs beside
// its engine onto the one it has just taken, [is], from [was].
func (c *Controller) carryAround(generation int, running, next NameRouting, was, is *wgConfig) {
	if !plainRouting(running) {
		c.carryRouting(generation, running, next)
	}
	if !next.OwnsRoutes() {
		c.moveServiceRoutes(generation, was, is)
	}
	c.carryExtras(generation)
}

// carryRouting moves the routes the server's addresses make, the resolver on
// the tunnel's address and the DNS guard. What does not go in fails the rules
// or the resolver, as at the start.
func (c *Controller) carryRouting(generation int, running, next NameRouting) {
	if next.OwnsRoutes() {
		c.mutex.Lock()
		luid, physical := c.luid, c.physical
		c.mutex.Unlock()
		// First: the driver binds the chosen programs to the tunnel's address.
		c.noteAdapter(generation, luid, bypassPermits(next, physical))
	}
	adapter, err := route.Find(Name, adapterWait)
	if err != nil {
		logging.Printf("the tunnel adapter %s is gone under another server: %v", Name, err)
		if next.OwnsRoutes() || next.RoutesNames() {
			c.noteNameRouting(generation, dnsroute.RoutingFailed)
		}
		if next.NeedsResolver() {
			c.noteResolver(generation, dnsroute.ResolverFailed)
		}
		return
	}
	acting := true
	if next.OwnsRoutes() {
		if acting, err = c.carryTunnelRoutes(generation, adapter, running, next); err != nil {
			return
		}
	}
	if resolverMoves(running, next) {
		c.restartResolver(generation, next, adapter)
	} else {
		c.mutex.Lock()
		server := c.names
		c.mutex.Unlock()
		if server != nil {
			// The connections to the resolvers went through the old server.
			server.ResetUpstream()
		}
	}
	if guardMoves(running, next) {
		c.startDNSGuard(generation, next)
	}
	if !c.current(generation) {
		return
	}
	if !acting {
		c.noteNameRouting(generation, dnsroute.RoutingFailed)
	}
}

// carryTunnelRoutes moves the tunnel's routes onto those of the server the
// session holds by now, and owes what did not go in as a live change of the
// lists does.
func (c *Controller) carryTunnelRoutes(
	generation int, adapter tunnelRoutes, running, next NameRouting,
) (bool, error) {
	c.laying.Lock()
	moved, laid, err := c.moveTunnelRoutes(generation, adapter, running, next)
	c.laying.Unlock()
	if err == nil && !laid {
		c.oweLays(generation, adapter)
	}
	return moved, err
}

// moveServiceRoutes moves the routes the tunnel service laid from the old
// server's accepted addresses onto the new server's. It lays none again.
func (c *Controller) moveServiceRoutes(generation int, was, is *wgConfig) {
	running, next := serviceRoutes(was), serviceRoutes(is)
	if slices.Equal(running, next) {
		return
	}
	adapter, err := route.Find(Name, adapterWait)
	if err != nil {
		logging.Printf("the routes of the other server did not move: %v", err)
		return
	}
	c.noteRoutesAdapter(generation, adapter.LUID())
	if moved, _, err := c.moveRoutes(generation, adapter, running, next, 0, 0); err == nil && !moved {
		logging.Printf("the routes of the other server did not all move")
	}
}

// noteRoutesAdapter remembers the adapter whose routes the session moves, so
// the end of the session forgets what they met on it.
func (c *Controller) noteRoutesAdapter(generation int, luid uint64) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.generation == generation {
		c.routesLUID = luid
	}
}

// carryExtras stops the cover and raises it again with the post-quantum
// exchange for the new server: both stand on the tunnel's address and the
// peer, and the exchange builds on the new peer's first handshake.
func (c *Controller) carryExtras(generation int) {
	c.endCover()
	c.mutex.Lock()
	since, covered, negotiated := c.awake, c.coverProfile.Plan.Valid(), c.postQuantumPlan.Wanted()
	c.mutex.Unlock()
	if negotiated {
		c.renegotiate(generation, since)
	}
	if !covered {
		return
	}
	adapter, err := route.Find(Name, adapterWait)
	if err != nil {
		logging.Printf("cover lost the tunnel adapter under another server: %v", err)
		return
	}
	go c.startCover(generation, adapter)
}

// renegotiate raises the exchange again on the first handshake after [since].
func (c *Controller) renegotiate(generation int, since time.Time) {
	adapter, err := route.Find(Name, adapterWait)
	if err != nil {
		logging.Printf("the post-quantum exchange lost the tunnel adapter: %v", err)
		return
	}
	c.raisePostQuantum(generation, adapter, since)
}

// restartResolver raises the session's resolver again on the tunnel's address
// and toward the new server's resolvers. The routes its answers laid come off
// with the old one.
func (c *Controller) restartResolver(generation int, routing NameRouting, adapter *route.Adapter) {
	c.mutex.Lock()
	previous, physical := c.names, c.physical
	c.names, c.namesRouter, c.observer = nil, nil, nil
	c.mutex.Unlock()
	// First: the new resolver listens on the same address.
	if previous != nil {
		previous.Close()
	}
	c.syncNamesMissing(generation)
	state, started := dnsroute.ResolverFailed, false
	if err := adapter.WaitForAddress(routing.Listen, adapterWait); err != nil {
		logging.Printf("name routing: %v", err)
	} else {
		state, started = c.startResolver(generation, routing, adapter, physical)
	}
	if !c.current(generation) {
		return
	}
	if !started && routing.RoutesNames() {
		c.noteNameRouting(generation, dnsroute.RoutingFailed)
	}
	c.noteResolver(generation, state)
	if err := route.FlushResolverCache(); err != nil {
		logging.Printf("the DNS cache keeps answers from the old server: %v", err)
	}
}

// plainRouting is a session whose routes, names and resolvers are the tunnel
// service's own, none of them laid by this one.
func plainRouting(routing NameRouting) bool {
	return !routing.OwnsRoutes() && !routing.RoutesNames() &&
		!routing.NeedsResolver() && !routing.Refuses()
}

// followsServer answers whether a session laid as [running] carries what it
// lays onto a server whose config reads as [next]: all of it but the server's
// resolvers, the tunnel's address and the routes those make has to stay.
func followsServer(running, next NameRouting) bool {
	if running.OwnsRoutes() != next.OwnsRoutes() ||
		running.RoutesNames() != next.RoutesNames() ||
		running.NeedsResolver() != next.NeedsResolver() ||
		running.Refuses() != next.Refuses() ||
		running.GuardsNames() != next.GuardsNames() {
		return false
	}
	for _, routing := range []*NameRouting{&running, &next} {
		routing.Upstream, routing.Probed, routing.PlainNames = nil, nil, nil
		routing.KeptResolvers, routing.TunnelSubnets = nil, nil
		routing.Listen = netip.Addr{}
		routing.TunnelPrefixes = nil
	}
	return reflect.DeepEqual(running, next)
}

// resolverMoves answers whether the session's resolver has to be raised again:
// it listens on the tunnel's address, forwards to the server's resolvers and
// leaves the reverse zones of what the tunnel keeps out of the local ones.
func resolverMoves(running, next NameRouting) bool {
	return next.NeedsResolver() &&
		(running.Listen != next.Listen || !slices.Equal(running.Upstream, next.Upstream) ||
			!slices.Equal(running.PlainNames, next.PlainNames) ||
			!slices.Equal(running.keptInTunnel(), next.keptInTunnel()))
}

// guardMoves answers whether the DNS guard permits other resolvers under [next].
func guardMoves(running, next NameRouting) bool {
	return next.GuardsNames() &&
		(!slices.Equal(running.Resolvers(), next.Resolvers()) ||
			!slices.Equal(running.EncryptedUpstream(), next.EncryptedUpstream()))
}

// sameShape keeps the adapter for one peer either side under the same table.
func sameShape(running, next *wgConfig) bool {
	return len(running.Peers) == 1 && len(next.Peers) == 1 &&
		running.Interface.TableOff == next.Interface.TableOff
}

// keepsInterfaceKeys answers whether [next] names every interface key [was]
// does: `ToUAPI` leaves out what is zero, and a key left out keeps the old server's value.
func keepsInterfaceKeys(was, next string) bool {
	named := interfaceKeys(next)
	for key := range interfaceKeys(was) {
		if !named[key] {
			return false
		}
	}
	return true
}

func interfaceKeys(uapi string) map[string]bool {
	keys := map[string]bool{}
	for line := range strings.Lines(uapi) {
		key, _, _ := strings.Cut(strings.TrimSpace(line), "=")
		if key == "replace_peers" || key == "public_key" {
			break
		}
		if key != "" {
			keys[key] = true
		}
	}
	return keys
}

// endpointOf is the resolved address of the one peer, or nothing.
func endpointOf(config *wgConfig) netip.AddrPort {
	if len(config.Peers) == 0 {
		return netip.AddrPort{}
	}
	endpoint := config.Peers[0].Endpoint
	address, err := netip.ParseAddr(endpoint.Host)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(address.Unmap(), endpoint.Port)
}
