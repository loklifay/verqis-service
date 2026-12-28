package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis-service/internal/tcptable"
	"verqis.local/netkit/localnet"
)

// adapterWait: the tunnel service creates the adapter a moment after reporting
// Running.
const adapterWait = 10 * time.Second

// raiseSession runs once after the tunnel connects: the DNS guard first, as with
// `Table = off` the leak is open from now, then the adapter, then the routes and
// the resolver. Failures are reported, not fatal.
func (c *Controller) raiseSession(generation int, routing NameRouting) {
	defer c.noteSettled(generation)
	if routing.SystemDNS {
		c.readSystemResolvers(generation, 0)
	}
	c.startDNSGuard(generation, routing)
	c.startRefusals(generation, routing)
	if !c.current(generation) {
		return
	}

	adapter, err := c.findAdapter(adapterWait)
	if err != nil {
		logging.Printf("the tunnel adapter %s did not appear: %v", Name, err)
		c.noteNoAdapter(generation, routing)
		c.oweAdapter(generation, func(adapter *route.Adapter) {
			c.mutex.Lock()
			routing := c.routing
			c.mutex.Unlock()
			c.raiseOnAdapter(generation, routing, adapter)
		})
		return
	}

	// A stop during the wait ended the session.
	if !c.current(generation) {
		return
	}
	c.raiseOnAdapter(generation, routing, adapter)
}

// findAdapter is [route.Find] for the tunnel's adapter, unless a test stands in.
func (c *Controller) findAdapter(wait time.Duration) (*route.Adapter, error) {
	if c.findAdapterBy != nil {
		return c.findAdapterBy(wait)
	}
	return route.Find(Name, wait)
}

// noteNoAdapter fails the halves the session asked for: without the adapter
// neither the routes nor the resolver stand.
func (c *Controller) noteNoAdapter(generation int, routing NameRouting) {
	if routing.OwnsRoutes() || routing.RoutesNames() {
		c.noteNameRouting(generation, dnsroute.RoutingFailed)
	}
	if routing.NeedsResolver() {
		c.noteResolver(generation, dnsroute.ResolverFailed)
	}
}

// oweAdapter looks for an adapter that appeared past the wait and has [raise]
// put on it what waited for it.
func (c *Controller) oweAdapter(generation int, raise func(*route.Adapter)) {
	c.owedAdapter.owe(func() bool {
		adapter, err := c.findAdapter(0)
		if err != nil || !c.current(generation) {
			return false
		}
		logging.Printf("the tunnel adapter %s appeared late; raising what waited for it", Name)
		raise(adapter)
		return true
	}, func() {}, func() bool { return c.current(generation) })
}

// raiseOnAdapter is the rest of [Controller.raiseSession] once the adapter is
// there.
func (c *Controller) raiseOnAdapter(generation int, routing NameRouting, adapter *route.Adapter) {
	// A session reports only the halves it asked for.
	routes := routing.OwnsRoutes() || routing.RoutesNames()
	resolver := routing.NeedsResolver()

	// Before the routes: the kill switch needs the interface and the bypass list.
	c.noteAdapter(generation, uint64(adapter.LUID()), routing.BypassPrefixes)

	c.raisePostQuantum(generation, adapter, time.Time{})

	if routes || resolver {
		routingState, resolverState, owed := c.raiseNameRouting(generation, routing, adapter)
		if !c.current(generation) {
			return
		}
		if routes {
			c.noteNameRouting(generation, routingState)
		}
		if owed {
			c.oweLays(generation, adapter)
		}
		if resolver {
			c.noteResolver(generation, resolverState)
		}
	}
	// After the routes, which the target is asked through. On its own goroutine, as finding one takes seconds.
	go c.startCover(generation, adapter)
	// The adapter gets no resolver, and the cache holds the same network's answers.
	if !routing.SystemDNS {
		c.forgetCachedAnswers(generation, adapter)
	}
}

// forgetCachedAnswers flushes the DNS cache once the adapter has resolvers: earlier
// answers came from the network under the tunnel.
func (c *Controller) forgetCachedAnswers(generation int, adapter *route.Adapter) {
	if err := adapter.WaitForDNS(adapterWait); err != nil {
		logging.Printf("flushing the DNS cache without the tunnel's resolvers: %v", err)
	}
	if !c.current(generation) {
		return
	}
	if err := route.FlushResolverCache(); err != nil {
		logging.Printf("the DNS cache keeps answers from before the tunnel: %v", err)
	}
}

// raiseNameRouting answers what came of the routes and of the resolver, and
// whether a partial set alone failed them.
func (c *Controller) raiseNameRouting(
	generation int, routing NameRouting, adapter *route.Adapter,
) (dnsroute.RoutingState, dnsroute.ResolverState, bool) {
	// The resolver binds to an adapter address that appears after the adapter.
	ready := adapter.WaitForAddress(routing.Listen, adapterWait)

	if !c.current(generation) {
		return dnsroute.RoutingFailed, dnsroute.ResolverFailed, false
	}

	// Lets a stop interrupt a country's thousands of kernel calls.
	current := func() bool { return c.current(generation) }

	// The routes go in even without the address: with `Table = off` the tunnel carries nothing until then.
	acting := true
	if len(routing.TunnelPrefixes) > 0 {
		metric := routing.Metric()
		what := fmt.Sprintf("routes on the tunnel at metric %d", metric)
		laid, ended := layTimed(what, len(routing.TunnelPrefixes), func() (int, error) {
			return adapter.SetRoutes(routing.TunnelPrefixes, metric, current)
		})
		if ended {
			return dnsroute.RoutingFailed, dnsroute.ResolverFailed, false
		}
		acting = laid
	}

	bypass := c.sessionBypass(routing, route.Physical{})

	// The way out from under the tunnel, for the bypass routes and the observer.
	physical := route.Physical{}.WithLocalRoutes(routing.LocalRoutes)
	if len(bypass) > 0 || routing.followsNetwork() || routing.NeedsResolver() {
		// The tunnel is skipped, its own zero-metric default route is in by now.
		found, err := route.PhysicalInterface(adapter.LUID())
		if err != nil {
			logging.Printf("name routing: nothing leaves this machine past the tunnel: %v", err)
			// Only a rule pointing past the tunnel needs a way out.
			if routing.Rules.AnyBypass() || len(bypass) > 0 {
				acting = false
			}
		} else {
			physical = found.WithLocalRoutes(routing.LocalRoutes)
			c.mutex.Lock()
			if c.generation == generation {
				c.physical = physical
			}
			c.mutex.Unlock()
			logging.Printf("name routing: past the tunnel leaves by interface %d, metric %d, %d resolvers",
				physical.Interface().Index, physical.Interface().Metric,
				len(physical.Resolvers))
			bypass = c.sessionBypass(routing, physical)
		}
	}
	c.notePermits(generation, routing, physical)
	c.noteGateways(generation, physical)

	// A bypass needs a route as well as a kill switch permit.
	if len(bypass) > 0 {
		var stranded []netip.Prefix
		laid, ended := layTimed(
			"routes past the tunnel", len(bypass),
			func() (int, error) {
				count, left, err := c.layBypass(physical, bypass, current)
				stranded = left
				return count, err
			},
		)
		if ended {
			return dnsroute.RoutingFailed, dnsroute.ResolverFailed, false
		}
		if !laid || !c.closeStranded(generation, routing, stranded) {
			acting = false
		}
	}

	if !routing.NeedsResolver() {
		// No resolver needed: the routes above are the whole feature.
		if ready != nil {
			logging.Printf("local network: %v", ready)
			return dnsroute.RoutingFailed, dnsroute.ResolverOff, false
		}
		if !acting {
			return dnsroute.RoutingFailed, dnsroute.ResolverOff, true
		}
		return dnsroute.RoutingActive, dnsroute.ResolverOff, false
	}

	if ready != nil {
		// The error says whether the address is absent or still tentative.
		logging.Printf("name routing: %v", ready)
		return dnsroute.RoutingFailed, dnsroute.ResolverFailed, false
	}

	resolver, started := c.startResolver(generation, routing, adapter, physical)
	if !started {
		return dnsroute.RoutingFailed, dnsroute.ResolverFailed, false
	}
	if !acting {
		return dnsroute.RoutingFailed, resolver, true
	}
	return dnsroute.RoutingActive, resolver, false
}

// startResolver raises the session's resolver on the tunnel's address, over a
// new observer of its answers, and answers how it stands. The one it replaces is closed.
func (c *Controller) startResolver(
	generation int, routing NameRouting, adapter *route.Adapter, physical route.Physical,
) (dnsroute.ResolverState, bool) {
	router := dnsroute.NewHostRouter(adapter.LUID(), physical, &c.nameRoutes)
	excluded := excludedAddresses(routing)
	var blocker dnsroute.Blocker
	if routing.Refuses() {
		blocker = &c.refusals
	}
	observer := dnsroute.NewObserver(routing.Rules, c.permitted(c.gated(router)), excluded, blocker)
	observer.DecideExposureBy(c.exposureFor(observer))
	observer.Watch(c.watchMissing(generation))
	observer.HoldConnected(tcptable.Peers)

	server, err := dnsroute.Listen(
		routing.Listen, routing.upstream(), observer,
		func(failed *dnsroute.Server, _ error) { c.resolverFailed(generation, failed) },
	)
	if err != nil {
		// The address state tells a missing or tentative address from a fine one.
		logging.Printf("name routing: %v (the address is %s)",
			err, adapter.AddressState(routing.Listen))
		return dnsroute.ResolverFailed, false
	}
	server.SetLocal(
		route.BindControl(physical.Interface().Index), physical.Resolvers,
	)

	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		server.Close()
		return dnsroute.ResolverFailed, false
	}
	previous := c.names
	c.names = server
	c.namesRouter = router
	c.observer = observer
	c.mutex.Unlock()

	if previous != nil {
		previous.Close()
	}
	c.syncNamesMissing(generation)
	logging.Printf("name routing: watching answers on the tunnel resolver")
	return resolverStateOf(routing, physical), true
}

// watchMissing hears an observer's routes go missing or come back. Any word, from
// a replaced observer too, is a cue to read the current one.
func (c *Controller) watchMissing(generation int) func(missing bool) {
	return func(missing bool) {
		if missing {
			logging.Printf("name routing: answers went out without their routes")
		} else {
			logging.Printf("name routing: every answer has its route again")
		}
		c.syncNamesMissing(generation)
	}
}

// syncNamesMissing notes whether the session's current observer lacks routes.
// Serialized, so a reading taken earlier cannot land after a later one.
func (c *Controller) syncNamesMissing(generation int) {
	c.missingReports.Lock()
	defer c.missingReports.Unlock()
	c.mutex.Lock()
	observer := c.observer
	c.mutex.Unlock()
	c.noteNamesMissing(generation, observer != nil && observer.Missing().Now > 0)
}

// resolverFailed takes a resolver whose listener died out of the session and
// raises another until one binds. A late word of a replaced resolver changes nothing.
func (c *Controller) resolverFailed(generation int, failed *dnsroute.Server) {
	c.mutex.Lock()
	if c.generation != generation || c.names != failed {
		c.mutex.Unlock()
		return
	}
	c.names, c.namesRouter, c.observer = nil, nil, nil
	routesNames, routingWas := c.routing.RoutesNames(), c.nameRoutingState
	c.mutex.Unlock()
	if routesNames {
		c.noteNameRouting(generation, dnsroute.RoutingFailed)
	}
	c.noteResolver(generation, dnsroute.ResolverFailed)
	c.owedResolver.owe(func() bool { return c.raiseResolverAgain(generation) }, func() {
		logging.Printf("name routing: the resolver listens again")
		if routesNames {
			c.restoreNameRouting(generation, routingWas)
		}
	}, func() bool { return c.current(generation) })
}

// raiseResolverAgain answers whether the session has a resolver once more, or
// no longer needs one.
func (c *Controller) raiseResolverAgain(generation int) bool {
	c.mutex.Lock()
	routing, standing := c.routing, c.names != nil
	c.mutex.Unlock()
	if standing || !routing.NeedsResolver() {
		return true
	}
	adapter, err := route.Find(Name, adapterWait)
	if err != nil {
		logging.Printf("name routing: the resolver waits for the tunnel adapter: %v", err)
		return false
	}
	c.restartResolver(generation, routing, adapter)
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.names != nil
}

// restoreNameRouting puts back the routing state a dead resolver failed,
// unless something else has decided it since.
func (c *Controller) restoreNameRouting(generation int, state dnsroute.RoutingState) {
	c.mutex.Lock()
	if c.generation != generation || c.nameRoutingState != dnsroute.RoutingFailed {
		c.mutex.Unlock()
		return
	}
	c.nameRoutingState = state
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()
	c.emitState(snapshot)
}

// exposureFor decides, for the resolver over [observer], whether a name's flows
// leave past the tunnel to any of the addresses hinted for it, by the table the
// session's routes were laid from and the host routes its answers laid.
func (c *Controller) exposureFor(observer *dnsroute.Observer) func(string, []netip.Addr) bool {
	return func(name string, hints []netip.Addr) bool {
		c.mutex.Lock()
		table := c.tableLocked()
		c.mutex.Unlock()
		table.heldBy = observer.HoldingOf
		for _, verdict := range table.explain(name, hints, unattributed) {
			if verdict.Direction == string(dnsroute.DirectionBypass) {
				return true
			}
		}
		return false
	}
}

// tunnelGate is the part of [killswitch.TunnelGate] the name observer uses.
type tunnelGate interface {
	Permit(destination netip.Prefix) error
	Retain(standing []netip.Prefix) error
}

// laidIntoTunnel is as the router decides: everything but a bypass is laid on the tunnel.
func laidIntoTunnel(laid dnsroute.Route) bool { return laid.Direction != dnsroute.DirectionBypass }

func laidPastTunnel(laid dnsroute.Route) bool { return laid.Direction == dnsroute.DirectionBypass }

// addPermitted lays [routes] on [router] and permits each laid one [needs] picks. A refused
// permit fails its route, which is taken back. [stayed] is why that did not work.
func addPermitted(
	router dnsroute.Router, routes []dnsroute.Route, needs func(dnsroute.Route) bool,
	permitter string, permit func(netip.Prefix) error,
) (failed map[netip.Prefix]error, stayed error) {
	failed = router.Add(routes)
	var closed []netip.Prefix
	for _, wanted := range routes {
		if !needs(wanted) || failed[wanted.Destination] != nil {
			continue
		}
		if err := permit(wanted.Destination); err != nil {
			if failed == nil {
				failed = map[netip.Prefix]error{}
			}
			failed[wanted.Destination] = fmt.Errorf("%s: %w", permitter, err)
			closed = append(closed, wanted.Destination)
		}
	}
	if len(closed) > 0 {
		stayed = router.Remove(closed)
	}
	return failed, stayed
}

// gatedRouter opens the tunnel gate for each address a name answer routes into
// the tunnel, so a program outside an including list reaches it as a rule says.
// A gate that will not open fails the route, which is taken back.
type gatedRouter struct {
	dnsroute.Router
	gate tunnelGate
}

func (r gatedRouter) Add(routes []dnsroute.Route) map[netip.Prefix]error {
	failed, stayed := addPermitted(r.Router, routes, laidIntoTunnel, "tunnel gate", r.gate.Permit)
	if stayed != nil {
		logging.Printf("tunnel gate: routes to addresses it keeps closed stayed: %v", stayed)
	}
	return failed
}

// Retain keeps open only what the routes laid into the tunnel still need.
func (r gatedRouter) Retain(standing []dnsroute.Route) {
	var open []netip.Prefix
	for _, route := range standing {
		if laidIntoTunnel(route) {
			open = append(open, route.Destination)
		}
	}
	if err := r.gate.Retain(open); err != nil {
		logging.Printf("tunnel gate: addresses new rules took out of the tunnel stayed open: %v", err)
	}
}

func (c *Controller) gated(router dnsroute.Router) dnsroute.Router {
	if c.TunnelGate == nil {
		return router
	}
	return gatedRouter{Router: router, gate: c.TunnelGate}
}

// answerPermits is the part of [killswitch.Guard] the name observer uses.
type answerPermits interface {
	PermitAnswer(destination netip.Prefix) error
	ForgetAnswers(destinations []netip.Prefix)
	RetainAnswers(standing []netip.Prefix)
}

// permittedRouter lets out of the kill switch each address a name answer routes
// past the tunnel for as long as its route stands. A permit that will not go in
// fails the route.
type permittedRouter struct {
	dnsroute.Router
	permits answerPermits
}

func (r permittedRouter) Add(routes []dnsroute.Route) map[netip.Prefix]error {
	failed, stayed := addPermitted(r.Router, routes, laidPastTunnel, "kill switch", r.permits.PermitAnswer)
	if stayed != nil {
		logging.Printf("kill switch: routes past the tunnel it keeps closed stayed: %v", stayed)
	}
	return failed
}

// Remove closes what came off. A removal that cannot say which did leaves the
// permits to the retry of its routes.
func (r permittedRouter) Remove(destinations []netip.Prefix) error {
	err := r.Router.Remove(destinations)
	gone := destinations
	if err != nil {
		var partly *dnsroute.PartlyRemoved
		if !errors.As(err, &partly) {
			return err
		}
		gone = slices.DeleteFunc(slices.Clone(destinations), func(destination netip.Prefix) bool {
			_, stands := partly.Stayed[destination]
			return stands
		})
	}
	r.permits.ForgetAnswers(gone)
	return err
}

func (r permittedRouter) Retain(standing []dnsroute.Route) {
	if retainer, ok := r.Router.(dnsroute.Retainer); ok {
		retainer.Retain(standing)
	}
	var past []netip.Prefix
	for _, route := range standing {
		if laidPastTunnel(route) {
			past = append(past, route.Destination)
		}
	}
	r.permits.RetainAnswers(past)
}

func (c *Controller) permitted(router dnsroute.Router) dnsroute.Router {
	if c.AnswerPermits == nil {
		return router
	}
	return permittedRouter{Router: router, permits: c.AnswerPermits}
}

// took rounds how long a route set took.
func took(started time.Time) time.Duration {
	return time.Since(started).Round(time.Millisecond)
}

// layTimed lays one route set and logs how many of how many went in and how long it
// took. [acting] is false for a partial set. [ended] means the session went away,
// which is not a failure.
func layTimed(what string, total int, lay func() (int, error)) (acting, ended bool) {
	started := time.Now()
	laid, err := lay()
	switch {
	case errors.Is(err, route.ErrSessionEnded):
		return false, true
	case err != nil:
		logging.Printf("name routing: %d of %d %s went in over %s: %v",
			laid, total, what, took(started), err)
		return false, false
	default:
		logging.Printf("name routing: %d %s are ours, %s", laid, what, took(started))
		return true, false
	}
}

// resolverStateOf reports ResolverNoLocal when the network's resolver was asked
// for and none was offered.
func resolverStateOf(routing NameRouting, physical route.Physical) dnsroute.ResolverState {
	if routing.LocalResolver && len(physical.Resolvers) == 0 {
		logging.Printf(
			"name routing: the network offers no resolver of its own, " +
				"so names leaving past the tunnel are asked inside it",
		)
		return dnsroute.ResolverNoLocal
	}
	return dnsroute.ResolverActive
}

// startDNSGuard closes the leak that came with `Table = off`, only for a tunnel
// whose routes are ours. A failure is reported, not fatal, and the filters are
// tried again while the session lasts.
func (c *Controller) startDNSGuard(generation int, routing NameRouting) {
	if c.guardNames(generation, routing) {
		return
	}
	c.owedGuard.owe(func() bool {
		c.mutex.Lock()
		routing := c.routing
		c.mutex.Unlock()
		return c.guardNames(generation, routing)
	}, func() {}, func() bool { return c.current(generation) })
}

// guardNames answers whether the guard stands as [routing] wants it, or is no
// longer this session's to raise.
func (c *Controller) guardNames(generation int, routing NameRouting) bool {
	if !routing.GuardsNames() {
		return true
	}
	err := c.installDNSGuard(generation, routing)
	if errors.Is(err, killswitch.ErrSessionGone) {
		return true
	}
	if err != nil {
		logging.Printf("dns guard: names are leaking past the tunnel: %v", err)
		c.noteDNSGuard(generation, killswitch.DNSGuardFailed)
		return false
	}
	c.noteDNSGuard(generation, killswitch.DNSGuardActive)
	return true
}

// followExceptions replaces the guard already up once the kill switch exceptions moved.
func (c *Controller) followExceptions() {
	defer logging.Recover("the dns guard following the kill switch exceptions")
	c.mutex.Lock()
	generation, routing, guarded := c.generation, c.routing, c.guarded == c.generation
	c.mutex.Unlock()
	if !guarded {
		return
	}
	c.startDNSGuard(generation, routing)
	c.guardLatest(generation, routing)
}

// installDNSGuard replaces the guard's set with the one of [routing], a resolver under check opened to this process
// beside the session's own. One at a time, so the last set in is of the last exceptions read.
func (c *Controller) installDNSGuard(generation int, routing NameRouting) error {
	c.guarding.Lock()
	defer c.guarding.Unlock()
	c.mutex.Lock()
	if c.generation == generation {
		c.guarded = generation
	}
	c.mutex.Unlock()
	var excepted []netip.Addr
	if c.AllowedResolvers != nil {
		excepted = c.AllowedResolvers()
	}
	allowed := routing.Resolvers()
	if routing.SystemDNS {
		allowed = c.currentSystemResolvers()
	}
	protect := c.protectNames
	if protect == nil {
		protect = c.dnsGuard.Protect
	}
	upstream := routing.EncryptedUpstream()
	c.mutex.Lock()
	if c.checkedResolver.IsValid() {
		upstream = append(slices.Clone(upstream), c.checkedResolver)
	}
	c.mutex.Unlock()
	return protect(
		allowed, excepted, upstream, routing.AppExclude,
		func() bool { return c.current(generation) },
	)
}

// startRefusals opens the refusal set before the adapter, as a filter needs no
// interface.
func (c *Controller) startRefusals(generation int, routing NameRouting) {
	if routing.Refuses() {
		c.applyRefusals(generation, routing.refusals(), false)
	}
}

// applyRefusals opens the refusal set, or replaces it with [carry]. A failure
// fails the rules until a retry puts a set in.
func (c *Controller) applyRefusals(generation int, refusals killswitch.Refusals, carry bool) {
	if c.refuse(generation, refusals, carry) {
		return
	}
	c.owedRefusals.owe(func() bool {
		c.mutex.Lock()
		routing := c.routing
		c.mutex.Unlock()
		if !routing.Refuses() {
			note(c, generation, &c.refusalsFailed, false)
			return true
		}
		return c.refuse(generation, routing.refusals(), true)
	}, func() {
		logging.Printf("refusals: what a rule named is refused again")
	}, func() bool { return c.current(generation) })
}

// refuse answers whether the set stands, or is no longer this session's.
func (c *Controller) refuse(generation int, refusals killswitch.Refusals, carry bool) bool {
	install := c.installRefusals
	if install == nil {
		install = func(refusals killswitch.Refusals, carry bool, current func() bool) error {
			if carry {
				return c.refusals.Replace(refusals, current)
			}
			return c.refusals.Start(refusals, current)
		}
	}
	err := install(refusals, carry, func() bool { return c.current(generation) })
	if errors.Is(err, killswitch.ErrSessionGone) {
		return true
	}
	if err != nil {
		logging.Printf("refusals: what a rule named is not refused: %v", err)
		note(c, generation, &c.refusalsFailed, true)
		return false
	}
	note(c, generation, &c.refusalsFailed, false)
	return true
}

func (c *Controller) stopNameRouting() {
	c.mutex.Lock()
	server := c.names
	c.names = nil
	c.namesRouter = nil
	c.observer = nil
	c.physical = route.Physical{}
	c.unreachableGateways = nil
	hadSystemResolvers := c.systemResolvers != nil
	c.systemResolvers = nil
	c.mutex.Unlock()

	if hadSystemResolvers && c.OnSystemResolvers != nil {
		c.OnSystemResolvers(nil)
	}

	if server != nil {
		server.Close()
	}
	// Bypass routes are the only ones a vanishing adapter does not take along.
	c.bypass.Clear()
	c.dnsGuard.Release()
	c.refusals.Release()
	c.stranded.Release()
}

// oweLays lays the session's routes again until they all stand, then reports
// the rules acting. The routing and the way out are read at each try.
// Never called under [Controller.laying], which a retry takes under the debt's mutex.
func (c *Controller) oweLays(generation int, adapter tunnelRoutes) {
	current := func() bool { return c.current(generation) }
	note(c, generation, &c.routesOwed, true)
	c.owedLays.owe(func() bool {
		c.laying.Lock()
		defer c.laying.Unlock()
		c.mutex.Lock()
		routing, physical := c.routing, c.physical
		c.mutex.Unlock()
		if len(routing.TunnelPrefixes) > 0 {
			laid, ended := layTimed("routes on the tunnel, again", len(routing.TunnelPrefixes),
				func() (int, error) {
					return adapter.SetRoutes(routing.TunnelPrefixes, routing.Metric(), current)
				})
			if ended || !laid {
				return false
			}
		}
		// Without a way out the rules pointing past the tunnel do not act.
		if (routing.Rules.AnyBypass() || len(routing.BypassPrefixes) > 0) && !physical.Interface().Found() {
			return false
		}
		bypass := c.sessionBypass(routing, physical)
		if len(bypass) == 0 {
			return true
		}
		var stranded []netip.Prefix
		laid, ended := layTimed("routes past the tunnel, again", len(bypass),
			func() (int, error) {
				count, left, err := c.layBypass(physical, bypass, current)
				stranded = left
				return count, err
			})
		return !ended && laid && c.closeStranded(generation, routing, stranded)
	}, func() {
		logging.Printf("name routing: every route of the session is laid now")
		note(c, generation, &c.routesOwed, false)
		c.noteNameRouting(generation, dnsroute.RoutingActive)
	}, current)
}

// oweFollow moves the routes past the tunnel that did not follow the other
// adapters' routes again, until they all have or the session ends. The router's
// own way out decides.
func (c *Controller) oweFollow(generation int, router *dnsroute.HostRouter) {
	c.owedFollows.owe(func() bool {
		c.mutex.Lock()
		same := c.namesRouter == router
		c.mutex.Unlock()
		if !same {
			return true
		}
		if err := router.Refollow(); err != nil {
			logging.Printf("name routing: routes past the tunnel still do not all follow the routes of other adapters: %v", err)
			return false
		}
		return true
	}, func() {
		logging.Printf("name routing: routes past the tunnel follow the routes of other adapters now")
	}, func() bool { return c.current(generation) })
}

// closeStranded refuses the [stranded] prefixes the tunnel would carry: they are
// to go past it, and this network has no way out for their family. False when
// the refusal did not go in.
func (c *Controller) closeStranded(
	generation int, routing NameRouting, stranded []netip.Prefix,
) bool {
	carried := overlapping(stranded, routing.TunnelPrefixes)
	if len(stranded) > 0 {
		logging.Printf("name routing: %d prefixes past the tunnel have no way out on this network, the tunnel would carry %d",
			len(stranded), len(carried))
	}
	current := func() bool { return c.current(generation) }
	if len(carried) == 0 {
		c.stranded.ReleaseFor(current)
		return true
	}
	err := c.stranded.Start(carried, current)
	if err != nil && !errors.Is(err, killswitch.ErrSessionGone) {
		logging.Printf("stranded: the tunnel carries what is to go past it: %v", err)
		return false
	}
	return true
}

// rebindToNetwork points the resolver and the bypass routes at the current
// network. A way out that did not move is left alone, as laying routes is itself
// a change the network watch hears.
func (c *Controller) rebindToNetwork() {
	if generation, read := c.rebind(); !read {
		c.oweNetworkRead(generation)
	}
}

// oweNetworkRead reads the network again until it reads.
func (c *Controller) oweNetworkRead(generation int) {
	c.owedNetworkRead.owe(func() bool {
		_, read := c.rebind()
		return read
	}, func() {
		logging.Printf("name routing: the network reads again")
	}, func() bool { return c.current(generation) })
}

// rebind is a pass of [Controller.rebindToNetwork], false where the network
// would not read.
func (c *Controller) rebind() (int, bool) {
	c.rebinding.Lock()
	defer c.rebinding.Unlock()
	c.mutex.Lock()
	generation := c.generation
	server := c.names
	router := c.namesRouter
	routing := c.routing
	luid := c.luid
	previous := c.physical
	c.mutex.Unlock()
	// A late adapter is itself heard as a change of the network.
	if c.owedAdapter.owed() {
		go c.owedAdapter.now()
	}

	if server == nil && len(routing.BypassPrefixes) == 0 && !routing.followsNetwork() &&
		!routing.SystemDNS {
		if c.owedResolver.owed() {
			go c.owedResolver.now()
		}
		return generation, true
	}

	read := c.readPhysical
	if read == nil {
		read = route.PhysicalInterface
	}
	found, err := read(luid)
	switch {
	case errors.Is(err, route.ErrNoGateway):
		logging.Printf("name routing: nothing leaves this machine past the tunnel any more")
	case err != nil:
		logging.Printf("name routing: the network would not read, the routes past the tunnel stay: %v", err)
		return generation, false
	case found.Unread != 0:
		logging.Printf("name routing: parts %04b of the network would not read, the routes past the tunnel stay", found.Unread)
		return generation, false
	}
	physical := found.WithLocalRoutes(routing.LocalRoutes)
	moved := !physical.SameWayOut(previous)
	renamed := !slices.Equal(physical.Resolvers, previous.Resolvers)
	// A resolver changed by hand on any adapter moves no route at all.
	resolversMoved := routing.SystemDNS && !moved && !renamed && c.systemResolversMoved(generation, luid)
	if !moved && !renamed && !resolversMoved && physical.SameRoutes(previous) && physical.SameSubnets(previous) {
		return generation, true
	}
	c.laying.Lock()
	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		c.laying.Unlock()
		return generation, true
	}
	// A live change may have replaced the rules while the network was read.
	routing = c.routing
	physical = found.WithLocalRoutes(routing.LocalRoutes)
	c.physical = physical
	c.mutex.Unlock()
	c.laying.Unlock()

	if (moved || renamed) && routing.SystemDNS {
		c.readSystemResolvers(generation, luid)
	}
	// Outside laying: a failed read owes a retry, which takes laying under the debt's mutex.
	c.laying.Lock()
	c.mutex.Lock()
	routing = c.routing
	c.mutex.Unlock()
	if (moved || renamed || resolversMoved) && routing.SystemDNS {
		c.startDNSGuard(generation, routing)
		if !c.current(generation) {
			c.laying.Unlock()
			return generation, true
		}
	}
	short := c.layBypassAgain(generation, routing, physical, "routes past the tunnel after the move")
	c.laying.Unlock()
	if short {
		c.oweMovedLays(generation, routing)
	}
	c.notePermits(generation, routing, physical)
	c.noteGateways(generation, physical)
	if c.owedLays.owed() {
		go c.owedLays.now()
	}
	if c.owedResolver.owed() {
		go c.owedResolver.now()
	}

	if server == nil {
		return generation, true
	}
	if !moved {
		if renamed {
			server.SetLocal(route.BindControl(physical.Interface().Index), physical.Resolvers)
			c.noteResolver(generation, resolverStateOf(routing, physical))
			logging.Printf("name routing: the network now offers %d other resolvers", len(physical.Resolvers))
		}
		if router != nil {
			if err := router.Follow(physical); err != nil {
				logging.Printf("name routing: routes past the tunnel did not all follow the routes of other adapters: %v", err)
				c.oweFollow(generation, router)
			}
		}
		return generation, true
	}

	if router != nil {
		router.SetPhysical(physical)
	}
	server.MoveTo(route.BindControl(physical.Interface().Index), physical.Resolvers)
	// Connections to the config's servers were made from the old address.
	server.ResetUpstream()
	c.noteResolver(generation, resolverStateOf(routing, physical))

	logging.Printf("name routing: the ground moved; past the tunnel now leaves by interface %d, %d resolvers",
		physical.Interface().Index, len(physical.Resolvers))
	return generation, true
}

// layBypassAgain lays the session's routes past the tunnel on [physical] once
// the way out or the system resolvers moved. It answers whether they went in
// only partly, which the caller owes outside [Controller.laying].
func (c *Controller) layBypassAgain(generation int, routing NameRouting, physical route.Physical, what string) bool {
	bypass := c.sessionBypass(routing, physical)
	if len(bypass) == 0 && !routing.followsNetwork() && c.bypass.Count() == 0 {
		return false
	}
	current := func() bool { return c.current(generation) }
	var stranded []netip.Prefix
	laid, ended := layTimed(what, len(bypass), func() (int, error) {
		count, left, err := c.layBypass(physical, bypass, current)
		stranded = left
		return count, err
	})
	if ended {
		return false
	}
	closed := c.closeStranded(generation, routing, stranded)
	return !laid || !closed
}

// oweMovedLays fails the rules over a set the move laid only partly and lays it again.
func (c *Controller) oweMovedLays(generation int, routing NameRouting) {
	adapter, err := c.findAdapter(0)
	if err != nil {
		logging.Printf("name routing: the tunnel adapter is gone under the move: %v", err)
		return
	}
	if routing.OwnsRoutes() || routing.RoutesNames() {
		c.noteNameRouting(generation, dnsroute.RoutingFailed)
	}
	c.oweLays(generation, adapter)
}

// readSystemResolvers takes the network's resolvers for a [NameRouting.SystemDNS]
// session and hands them to the kill switch, [tunnel] left out once known. A
// list that would not read keeps the one read before and is read again.
func (c *Controller) readSystemResolvers(generation int, tunnel uint64) {
	read := c.readResolvers
	if read == nil {
		read = route.SystemResolvers
	}
	resolvers, err := read(tunnel)
	if err != nil {
		logging.Printf("system dns: the resolvers of the network were not read: %v", err)
		c.mutex.Lock()
		held := c.systemResolvers != nil && c.generation == generation
		c.mutex.Unlock()
		c.owedSystemResolvers.owe(func() bool {
			resolvers, err := read(tunnel)
			if err != nil {
				return false
			}
			c.takeSystemResolvers(generation, resolvers)
			c.laying.Lock()
			c.mutex.Lock()
			routing, physical := c.routing, c.physical
			c.mutex.Unlock()
			c.startDNSGuard(generation, routing)
			short := c.current(generation) &&
				c.layBypassAgain(generation, routing, physical, "routes past the tunnel for the resolvers read again")
			c.laying.Unlock()
			if short {
				c.oweMovedLays(generation, routing)
			}
			return true
		}, func() {
			logging.Printf("system dns: the resolvers of the network are read again")
		}, func() bool { return c.current(generation) })
		if held {
			return
		}
	}
	c.takeSystemResolvers(generation, resolvers)
}

// systemResolversMoved reads the network's resolvers on a pass whose way out
// stayed and takes them when they differ from the list the session names with.
func (c *Controller) systemResolversMoved(generation int, tunnel uint64) bool {
	read := c.readResolvers
	if read == nil {
		read = route.SystemResolvers
	}
	resolvers, err := read(tunnel)
	if err != nil || slices.Equal(resolvers, c.currentSystemResolvers()) {
		return false
	}
	logging.Printf("system dns: the resolvers of the network changed in place")
	c.takeSystemResolvers(generation, resolvers)
	return true
}

func (c *Controller) takeSystemResolvers(generation int, resolvers []netip.Addr) {
	if len(resolvers) == 0 {
		logging.Printf("system dns: the network offers no resolver, so names will not resolve")
	} else {
		logging.Printf("system dns: names go to %d resolvers of the network", len(resolvers))
	}

	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		return
	}
	// Never nil once read, so the stop tells the kill switch.
	c.systemResolvers = append(make([]netip.Addr, 0, len(resolvers)), resolvers...)
	c.mutex.Unlock()

	if c.OnSystemResolvers != nil {
		c.OnSystemResolvers(resolvers)
	}
}

func (c *Controller) currentSystemResolvers() []netip.Addr {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return append([]netip.Addr(nil), c.systemResolvers...)
}

// sessionBypass is what leaves past the tunnel by route on [physical]. The public
// resolvers of a [NameRouting.SystemDNS] session go too, kept out of the kill
// switch's bypass list, which would open every port to them.
func (c *Controller) sessionBypass(routing NameRouting, physical route.Physical) []netip.Prefix {
	if !routing.SystemDNS {
		return bypassPermits(routing, physical)
	}
	bypass := slices.Clone(bypassPermits(routing, physical))
	for _, resolver := range c.currentSystemResolvers() {
		if resolver.IsPrivate() || resolver.IsLoopback() || resolver.IsLinkLocalUnicast() ||
			!resolver.IsGlobalUnicast() {
			continue
		}
		bypass = append(bypass, netip.PrefixFrom(resolver, resolver.BitLen()))
	}
	return bypass
}

func (c *Controller) layBypass(
	physical route.Physical, prefixes []netip.Prefix, current func() bool,
) (int, []netip.Prefix, error) {
	if c.layRoutesPast != nil {
		return c.layRoutesPast(physical, prefixes, current)
	}
	return c.bypass.Lay(physical, prefixes, current)
}

// excludedAddresses are never routed by a name rule: every resolver the session
// asks.
func excludedAddresses(routing NameRouting) []netip.Addr {
	excluded := make([]netip.Addr, 0, 2)
	for _, upstream := range routing.Upstream {
		if address, err := netip.ParseAddr(upstream); err == nil {
			excluded = append(excluded, address)
		}
	}
	return append(excluded, routing.ResolverRules.Addresses()...)
}

// bypassPermits are what the kill switch lets past the tunnel on [physical].
func bypassPermits(routing NameRouting, physical route.Physical) []netip.Prefix {
	followed := followedLocalNetworks(routing, physical)
	if len(followed) == 0 {
		return routing.BypassPrefixes
	}
	return slices.Concat(routing.BypassPrefixes, followed)
}

// followedLocalNetworks are what of [NameRouting.followedNetworks] leaves past
// the tunnel on [physical]: the candidates narrowed to its subnets, and the
// networks whose gateway one of its adapters stands near.
func followedLocalNetworks(routing NameRouting, physical route.Physical) []netip.Prefix {
	narrowed := localnet.Narrow(routing.ConnectedLocalNetworks, physical.ConnectedPrefixes())
	return append(narrowed, physical.WithLocalRoutes(routing.LocalRoutes).ReachableLocalNetworks()...)
}

// noteGateways reports the networks of local routes whose gateway no adapter
// stands near, left out of the bypass. Reported once per change.
func (c *Controller) noteGateways(generation int, physical route.Physical) {
	unreachable := physical.UnreachableGateways()
	c.mutex.Lock()
	if c.generation != generation || slices.Equal(c.unreachableGateways, unreachable) {
		c.mutex.Unlock()
		return
	}
	c.unreachableGateways = unreachable
	snapshot := c.snapshotLocked()
	c.mutex.Unlock()
	logGateways(unreachable)
	c.emitState(snapshot)
}

func logGateways(unreachable []route.LocalRoute) {
	if len(unreachable) > 0 {
		logging.Printf("local routes: %d networks behind a gateway of the local network have no way, no adapter stands near their gateway",
			len(unreachable))
	} else {
		logging.Printf("local routes: every network behind a gateway of the local network has its way")
	}
}

// notePermits tells the kill switch the session's ways past the tunnel on
// [physical], which the followed local networks make move with the network.
func (c *Controller) notePermits(generation int, routing NameRouting, physical route.Physical) {
	if !routing.followsNetwork() || c.OnBypassPermits == nil || !c.current(generation) {
		return
	}
	c.OnBypassPermits(bypassPermits(routing, physical))
}
