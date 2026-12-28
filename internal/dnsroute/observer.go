package dnsroute

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"verqis-service/internal/flowcond"
	"verqis-service/internal/logging"
	"verqis.local/netkit/dnswire"
)

type Route struct {
	Destination netip.Prefix
	Direction   Direction
}

// Router installs and removes host routes, a batch at a time: on Windows each
// change of the set costs a flush of its record to disk.
type Router interface {
	// Add answers why each route that did not go in failed.
	Add(routes []Route) map[netip.Prefix]error
	// Remove answers [PartlyRemoved] where it knows which routes stayed.
	Remove(destinations []netip.Prefix) error
}

// PartlyRemoved names the routes of a removal that still stand.
type PartlyRemoved struct {
	Stayed map[netip.Prefix]struct{}
	Err    error
}

func (e *PartlyRemoved) Error() string {
	return fmt.Sprintf("%d routes stayed: %v", len(e.Stayed), e.Err)
}

func (e *PartlyRemoved) Unwrap() error { return e.Err }

// Retainer is a [Router] that keeps more for its routes than the routes, and is
// told which routes stand once new rules have settled, to drop what the others
// needed.
type Retainer interface {
	Retain(standing []Route)
}

// Blocker refuses an address's traffic, or the part of it [when] holds, which a
// route cannot express.
type Blocker interface {
	Refuse(destination netip.Prefix, when flowcond.Condition) error
}

// Decision is one address the observer wants routed, and for how long.
type Decision struct {
	Destination netip.Prefix
	Direction   Direction
	Expires     time.Time

	// name answered for the address, so new rules can tell whether the route still holds.
	name string

	// shared: another name answered with the address and asked it the other way.
	shared bool
}

// refusal is one address an answer refused, kept as [Decision] keeps a route.
type refusal struct {
	name   string
	shared bool
}

// Holding is what an answer laid for an address: its route's direction, or a
// refusal, and the name it answered.
type Holding struct {
	Direction Direction
	Name      string
}

const (
	// connectionHold keeps an expired route with a connection on it until the next sweep looks again.
	connectionHold = time.Minute

	// Bound what new rules can still route from answers already handed out.
	mostRecentAddresses = 4096
	mostRecentNames     = 4
)

// recentAnswer is an address answers handed out, under which names and until
// when a program may still hold it without asking again: each name until its
// own answer runs out, the address until the last of them does.
type recentAnswer struct {
	names   []heldName
	expires time.Time
}

type heldName struct {
	name    string
	expires time.Time
}

// Observer installs the routes a name policy asks for once a name is looked up, and
// removes them when they expire.
type Observer struct {
	rules   atomic.Pointer[Rules]
	router  Router
	blocker Blocker

	// excluded are never routed, so the resolvers stay reachable. Each is here once.
	excluded []netip.Addr

	now func() time.Time

	// writes lets one change of the router run at a time. Taken before [mutex], never while holding it.
	writes sync.Mutex

	mutex sync.Mutex
	// open gathers the routes answers ask for while a write runs, writing says a writer is on its way.
	open    *batch
	writing bool
	// changing counts the changes waiting for [writes], the writer hands over to them after its batch.
	changing int
	// queued is the batch each address waits in, an answer for it is sent only once that batch is in.
	queued map[netip.Prefix]*batch

	installed map[netip.Prefix]Decision
	// unremoved are routes the router failed to take away, tried again at each expiry, none of them [installed].
	unremoved map[netip.Prefix]struct{}
	// unrouted is logged once per session.
	unrouted bool

	// refused never expires, as a program already holding the address would connect without asking.
	refused map[flowcond.Refusal]refusal

	// missed are answers handed out without the route or refusal they asked for.
	missed  map[netip.Prefix]time.Time
	misses  int64
	watcher func(missing bool)

	// Neither set has a bound yet, these measure what one would have to hold.
	mostRoutes int
	slowest    time.Duration

	// recent lets new rules route an address a program already holds.
	recent map[netip.Prefix]recentAnswer
	// expiring orders [recent] by expiry for the bound.
	expiring expiries

	// exposure is the session's whole decision of where a name's flows go, nil leaves it to the name rules.
	exposure func(name string, hints []netip.Addr) bool

	// peers names the addresses with a TCP connection on them, nil lets every route expire on time.
	peers func() (map[netip.Addr]struct{}, error)
	// peersFailed is logged once per session.
	peersFailed bool
}

// Missing is how many answers lack their route now, and in the whole session.
type Missing struct {
	Now   int
	Total int64
}

// Held is what the session's answers have asked of the routing table and the
// firewall: routes now and at most, refusals, and the slowest single change.
type Held struct {
	Routes     int
	MostRoutes int
	Refusals   int
	Slowest    time.Duration

	// Shared counts the addresses held now that names going different ways answered with.
	Shared int
}

func (o *Observer) Held() Held {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	shared := 0
	for _, decision := range o.installed {
		if decision.shared {
			shared++
		}
	}
	for _, refused := range o.refused {
		if refused.shared {
			shared++
		}
	}
	return Held{
		Routes:     len(o.installed),
		MostRoutes: o.mostRoutes,
		Refusals:   len(o.refused),
		Slowest:    o.slowest,
		Shared:     shared,
	}
}

// HoldingOf is what an answer laid for [address], whichever name it answered:
// the route explanation asks it, as a host route outranks every other.
func (o *Observer) HoldingOf(address netip.Addr) (Holding, bool) {
	destination := netip.PrefixFrom(address, address.BitLen())
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if refused, found := o.refused[flowcond.Refusal{Prefix: destination}]; found {
		return Holding{Direction: DirectionBlock, Name: refused.name}, true
	}
	if decision, found := o.installed[destination]; found {
		return Holding{Direction: decision.Direction, Name: decision.name}, true
	}
	return Holding{}, false
}

// timed runs one answer's routes or one refusal, keeping the slowest.
// Called with the mutex held.
func (o *Observer) timed(change func()) {
	started := time.Now()
	change()
	o.slowest = max(o.slowest, time.Since(started))
}

func NewObserver(
	rules Rules, router Router, excluded []netip.Addr, blocker Blocker,
) *Observer {
	observer := &Observer{
		router:    router,
		blocker:   blocker,
		excluded:  slices.Compact(slices.SortedFunc(slices.Values(excluded), netip.Addr.Compare)),
		now:       time.Now,
		queued:    make(map[netip.Prefix]*batch),
		installed: make(map[netip.Prefix]Decision),
		unremoved: make(map[netip.Prefix]struct{}),
		refused:   make(map[flowcond.Refusal]refusal),
		missed:    make(map[netip.Prefix]time.Time),
		recent:    make(map[netip.Prefix]recentAnswer),
	}
	observer.rules.Store(&rules)
	return observer
}

// HoldConnected keeps an expired route while [peers] still names its address: removing it
// would carry the open connection's next packet out another way, which drops it. Called
// before the observer serves.
func (o *Observer) HoldConnected(peers func() (map[netip.Addr]struct{}, error)) { o.peers = peers }

// Watch is told each time answers start or stop lacking their routes. Called
// before the observer serves.
func (o *Observer) Watch(watcher func(missing bool)) { o.watcher = watcher }

func (o *Observer) Missing() Missing {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	return Missing{Now: len(o.missed), Total: o.misses}
}

// settle runs a change to [missed] under the lock and tells the watcher outside
// it whether the change flipped anything.
func (o *Observer) settle(change func()) {
	o.mutex.Lock()
	before := len(o.missed) > 0
	change()
	after := len(o.missed) > 0
	o.mutex.Unlock()
	if before != after && o.watcher != nil {
		o.watcher(after)
	}
}

// Called with the mutex held.
func (o *Observer) miss(decision Decision) {
	o.misses++
	o.missed[decision.Destination] = decision.Expires
}

type Answer struct {
	Name    string
	Address netip.Addr
	TTL     time.Duration
}

// Observe routes the answers of one response, both families alike, and reports what it
// installed. It returns once every route the answers need is in, new ones go in by one write.
func (o *Observer) Observe(answers []Answer) []Decision {
	applied := make([]Decision, 0, len(answers))
	_ = o.observe(context.Background(), answers, &applied)
	return applied
}

// routeAnswers is [Observe] that stops waiting for the routes once [ctx] ends and reports nothing.
// They still go in, the answer, which must not go out before them, is not sent.
func (o *Observer) routeAnswers(ctx context.Context, answers []Answer) error {
	return o.observe(ctx, answers, nil)
}

// observe adds what it installed to [applied] where that is not nil.
func (o *Observer) observe(ctx context.Context, answers []Answer, applied *[]Decision) error {
	if len(answers) == 0 {
		return nil
	}

	now := o.now()
	var awaited []*batch
	var own *batch
	var asked []Decision
	lead := false
	o.settle(func() {
		for _, answer := range answers {
			if answer.Address.IsValid() && !o.isExcluded(answer.Address) {
				o.remember(answer, now)
			}
		}
		asked, awaited = o.decideLocked(answers, now, applied)
		if len(asked) == 0 {
			return
		}
		own = o.enqueueLocked(asked, applied != nil)
		awaited = append(awaited, own)
		if !o.writing {
			o.writing, lead = true, true
		}
	})
	if lead {
		go func() {
			o.writes.Lock()
			defer o.writes.Unlock()
			o.drain()
		}()
	}
	for _, waited := range awaited {
		select {
		case <-waited.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if applied == nil {
		return nil
	}
	for _, decision := range asked {
		if laid, found := own.laid[decision.Destination]; found {
			*applied = append(*applied, laid)
		}
	}
	return nil
}

// batch is the routes of several answers, laid by one write of the router.
type batch struct {
	wanted []Decision
	index  map[netip.Prefix]int
	// laid is what went in, read once [done] is closed, nil where no answer reports it.
	laid map[netip.Prefix]Decision
	done chan struct{}
}

// enqueueLocked puts [wanted] into the open batch and answers it. A later answer for an
// address already in it renews or turns its route. [reported] has the batch note what
// went in. Called with the mutex held.
func (o *Observer) enqueueLocked(wanted []Decision, reported bool) *batch {
	if o.open == nil {
		o.open = &batch{
			index: map[netip.Prefix]int{},
			done:  make(chan struct{}),
		}
	}
	open := o.open
	if reported && open.laid == nil {
		open.laid = map[netip.Prefix]Decision{}
	}
	for _, decision := range wanted {
		o.queued[decision.Destination] = open
		if index, found := open.index[decision.Destination]; found {
			if open.wanted[index].Direction == decision.Direction {
				open.wanted[index] = extended(open.wanted[index], decision)
			} else {
				open.wanted[index] = decision
			}
			continue
		}
		open.index[decision.Destination] = len(open.wanted)
		open.wanted = append(open.wanted, decision)
	}
	return open
}

// drain writes the open batch, and each one gathered meanwhile, until none is
// left or a change waits for [writes] and takes over what is left. Called with
// [writes] held and the mutex not.
func (o *Observer) drain() {
	for {
		o.mutex.Lock()
		next := o.open
		if next == nil || o.changing > 0 {
			o.writing = false
			o.mutex.Unlock()
			return
		}
		o.open = nil
		routes := routesOf(next.wanted)
		o.mutex.Unlock()

		started := time.Now()
		failed := o.router.Add(routes)
		took := time.Since(started)

		o.settle(func() {
			o.slowest = max(o.slowest, took)
			o.landedLocked(next, failed)
		})
	}
}

// landedLocked records what of [written] went in and lets its answers go.
// Called with the mutex held.
func (o *Observer) landedLocked(written *batch, failed map[netip.Prefix]error) {
	for _, decision := range written.wanted {
		if o.queued[decision.Destination] == written {
			delete(o.queued, decision.Destination)
		}
	}
	o.recordLocked(written.wanted, failed, written.laid)
	close(written.done)
}

// lockWrites takes [writes] for a change of the rules or the routes, which then
// writes the open batch itself by [Observer.writeOpenLocked].
func (o *Observer) lockWrites() {
	o.mutex.Lock()
	o.changing++
	o.mutex.Unlock()
	o.writes.Lock()
	o.mutex.Lock()
	o.changing--
	o.mutex.Unlock()
}

// writeOpenLocked writes the batch gathered before the change about to run, so
// no answer decided before the change overtakes it. Called with [writes] and
// the mutex held.
func (o *Observer) writeOpenLocked() {
	next := o.open
	if next == nil {
		return
	}
	o.open = nil
	var failed map[netip.Prefix]error
	o.timed(func() { failed = o.router.Add(routesOf(next.wanted)) })
	o.landedLocked(next, failed)
}

func routesOf(decisions []Decision) []Route {
	routes := make([]Route, 0, len(decisions))
	for _, decision := range decisions {
		routes = append(routes, Route{Destination: decision.Destination, Direction: decision.Direction})
	}
	return routes
}

// heldLocked is the route an address has or waits for, the waiting one first:
// it is the newer word. Called with the mutex held.
func (o *Observer) heldLocked(destination netip.Prefix) (Decision, *batch, bool) {
	if waiting, found := o.queued[destination]; found {
		return waiting.wanted[waiting.index[destination]], waiting, true
	}
	decision, found := o.installed[destination]
	return decision, nil, found
}

// decideLocked answers the routes [answers] ask for anew and the batches
// their standing ones wait in, adding refusals to [applied]. Called with the
// mutex held.
func (o *Observer) decideLocked(answers []Answer, now time.Time, applied *[]Decision) ([]Decision, []*batch) {
	rules := o.rules.Load()
	if rules.Empty() {
		return nil, nil
	}
	var awaited []*batch
	var wanted []Decision
	pending := map[netip.Prefix]int{}
	// A response repeats one name for all its addresses, the patterns are walked once for it.
	var name string
	var direction Direction
	var held []flowcond.Condition
	decided := false
	for _, answer := range answers {
		if !answer.Address.IsValid() || o.isExcluded(answer.Address) {
			continue
		}
		destination := netip.PrefixFrom(
			answer.Address,
			answer.Address.BitLen(),
		)
		if !decided || answer.Name != name {
			name, decided = answer.Name, true
			direction, _ = rules.Match(name)
			held = rules.HeldFor(name)
		}
		o.refuseHeld(destination, answer, now, held)
		shared := o.markShared(destination, direction)
		if index, found := pending[destination]; found && wanted[index].Direction != direction {
			wanted[index].shared = true
			shared = true
		}
		if direction == rules.Default {
			continue
		}

		decision := Decision{
			Destination: destination,
			Direction:   direction,
			Expires:     now.Add(dnswire.Lifetime(answer.TTL)),
			name:        answer.Name,
			shared:      shared,
		}

		if direction == DirectionBlock {
			refused, err := o.refuse(flowcond.Refusal{Prefix: destination}, answer.Name)
			if err != nil {
				o.miss(decision)
			} else if refused {
				delete(o.missed, destination)
				if applied != nil {
					*applied = append(*applied, decision)
				}
			}
			continue
		}

		existing, waiting, known := o.heldLocked(destination)
		if known && existing.Direction == direction {
			if waiting == nil {
				o.installed[destination] = extended(existing, decision)
				continue
			}
			waiting.wanted[waiting.index[destination]] = extended(existing, decision)
			if !slices.Contains(awaited, waiting) {
				awaited = append(awaited, waiting)
			}
			continue
		}
		if index, found := pending[destination]; found {
			if wanted[index].Direction == direction {
				wanted[index] = extended(wanted[index], decision)
			} else {
				wanted[index] = decision
			}
			continue
		}
		pending[destination] = len(wanted)
		wanted = append(wanted, decision)
	}
	return wanted, awaited
}

// extended is [held] renewed by a later answer for the same address and way. A shorter
// answer must not cut short a route an earlier one promised to a stub's cache.
func extended(held, later Decision) Decision {
	if later.Expires.After(held.Expires) {
		held.Expires = later.Expires
	}
	held.name = later.name
	held.shared = held.shared || later.shared
	return held
}

// route installs [wanted] together under the lock, for a change of the rules
// that no answer may overtake. Called with [writes] and the mutex held.
func (o *Observer) route(wanted []Decision) {
	if len(wanted) == 0 {
		return
	}
	var failed map[netip.Prefix]error
	o.timed(func() { failed = o.router.Add(routesOf(wanted)) })
	o.recordLocked(wanted, failed, nil)
}

// recordLocked notes which of [wanted] went in, into [laid] too when given.
// Called with the mutex held.
func (o *Observer) recordLocked(wanted []Decision, failed map[netip.Prefix]error, laid map[netip.Prefix]Decision) {
	for _, decision := range wanted {
		if err := failed[decision.Destination]; err != nil {
			if !o.unrouted {
				o.unrouted = true
				logging.Printf("dns: an answer was not routed and its traffic takes the default: %v", err)
			}
			o.miss(decision)
			continue
		}
		delete(o.missed, decision.Destination)
		delete(o.unremoved, decision.Destination)
		o.installed[decision.Destination] = decision
		if laid != nil {
			laid[decision.Destination] = decision
		}
	}
	o.mostRoutes = max(o.mostRoutes, len(o.installed))
}

// Expire removes the routes whose lifetime ran out, and answers those the router
// took away.
func (o *Observer) Expire() []netip.Prefix {
	now := o.now()
	connected := o.connectedIfExpiring(now)
	var removed []netip.Prefix
	o.lockWrites()
	defer o.writes.Unlock()
	o.settle(func() {
		o.writeOpenLocked()
		var expired []netip.Prefix
		for destination, decision := range o.installed {
			if decision.Expires.After(now) {
				continue
			}
			if _, open := connected[destination.Addr()]; open {
				decision.Expires = now.Add(connectionHold)
				o.installed[destination] = decision
				continue
			}
			delete(o.installed, destination)
			expired = append(expired, destination)
		}
		removed = o.removeLocked(slices.AppendSeq(expired, maps.Keys(o.unremoved)))
		for destination, expires := range o.missed {
			if !expires.After(now) {
				delete(o.missed, destination)
			}
		}
		o.forgetExpired(now)
	})
	return removed
}

// connectedIfExpiring reads the connection table outside the locks, and only when a route is due.
// A table that does not arrive leaves the routes to expire on time.
func (o *Observer) connectedIfExpiring(now time.Time) map[netip.Addr]struct{} {
	if o.peers == nil {
		return nil
	}
	o.mutex.Lock()
	due := false
	for _, decision := range o.installed {
		if !decision.Expires.After(now) {
			due = true
			break
		}
	}
	o.mutex.Unlock()
	if !due {
		return nil
	}
	connected, err := o.peers()
	if err != nil {
		o.mutex.Lock()
		first := !o.peersFailed
		o.peersFailed = true
		o.mutex.Unlock()
		if first {
			logging.Printf("dns: the connection table did not arrive, routes expire on time: %v", err)
		}
		return nil
	}
	return connected
}

// removeLocked takes [destinations] away and answers those the router did, the rest wait in
// [Observer.unremoved]. A batch that failed is taken apart to tell which. Called with the mutex held.
func (o *Observer) removeLocked(destinations []netip.Prefix) []netip.Prefix {
	if len(destinations) == 0 {
		return nil
	}
	err := o.router.Remove(destinations)
	if err == nil {
		for _, destination := range destinations {
			delete(o.unremoved, destination)
		}
		return destinations
	}
	var partly *PartlyRemoved
	known := errors.As(err, &partly)
	removed := make([]netip.Prefix, 0, len(destinations))
	for _, destination := range destinations {
		var stayed error
		if known {
			if _, stands := partly.Stayed[destination]; stands {
				stayed = partly.Err
			}
		} else {
			stayed = o.router.Remove([]netip.Prefix{destination})
		}
		if stayed != nil {
			if _, known := o.unremoved[destination]; !known {
				logging.Printf("dns: a route did not come away and is tried again: %v", stayed)
			}
			o.unremoved[destination] = struct{}{}
			continue
		}
		delete(o.unremoved, destination)
		removed = append(removed, destination)
	}
	return removed
}

// ClampTTLs caps each answer's TTL to the lifetime of the route its address holds, so a
// stub's cache never outlives the route. A block address keeps its TTL, as its refusal does not expire. A CNAME is capped
// with them, an HTTPS record by the routes of its hints.
func (o *Observer) ClampTTLs(response *dns.Msg) {
	if response == nil {
		return
	}

	o.mutex.Lock()
	defer o.mutex.Unlock()

	if len(o.installed) == 0 {
		return
	}
	now := o.now()
	shortest, routedAny := uint32(0), false
	for _, section := range [][]dns.RR{response.Answer, response.Extra} {
		for _, record := range section {
			var addresses []netip.Addr
			if https, ok := record.(*dns.HTTPS); ok {
				addresses = hintsOf(https)
			} else if address, ok := addressOf(record); ok {
				addresses = []netip.Addr{address}
			}
			remaining, routed := o.soonestLocked(addresses, now)
			if !routed {
				continue
			}
			header := record.Header()
			header.Ttl = min(header.Ttl, uint32(remaining/time.Second))
			if !routedAny || header.Ttl < shortest {
				shortest, routedAny = header.Ttl, true
			}
		}
	}
	if !routedAny {
		return
	}
	for _, record := range response.Answer {
		switch typed := record.(type) {
		case *dns.CNAME:
			typed.Hdr.Ttl = min(typed.Hdr.Ttl, shortest)
		case *dns.HTTPS:
			if target := canonical(typed.Target); target != "" && target != canonical(typed.Hdr.Name) {
				typed.Hdr.Ttl = min(typed.Hdr.Ttl, shortest)
			}
		}
	}
}

// soonestLocked is how long the soonest of the routes [addresses] hold has left.
// Called with the mutex held.
func (o *Observer) soonestLocked(addresses []netip.Addr, now time.Time) (time.Duration, bool) {
	soonest, routed := time.Duration(0), false
	for _, address := range addresses {
		decision, found := o.installed[netip.PrefixFrom(address, address.BitLen())]
		if !found {
			continue
		}
		remaining := decision.Expires.Sub(now)
		if remaining <= 0 {
			continue
		}
		if !routed || remaining < soonest {
			soonest, routed = remaining, true
		}
	}
	return soonest, routed
}

// Clear takes every route back, as the tunnel goes down, a start fails or the
// network moves. The watcher hears the missing routes go with them.
func (o *Observer) Clear() {
	o.lockWrites()
	defer o.writes.Unlock()
	o.settle(func() {
		o.writeOpenLocked()
		leftover := slices.AppendSeq(slices.Collect(maps.Keys(o.installed)), maps.Keys(o.unremoved))
		clear(o.installed)
		o.removeLocked(leftover)
		// The refusal filters go with their set, only the record is cleared here.
		clear(o.refused)
		clear(o.missed)
		clear(o.recent)
		o.expiring = nil
	})
}

// RuledInto answers whether a rule, not the default, sends the flows of [name] into the tunnel.
func (o *Observer) RuledInto(name string) bool {
	direction, matched := o.rules.Load().Match(name)
	return matched && direction == DirectionTunnel
}

// Direction answers where a name's traffic goes, from the same rules as the routes.
func (o *Observer) Direction(name string) Direction {
	direction, _ := o.rules.Load().Match(name)
	return direction
}

// DecideExposureBy hands over the session's decision of whether a name's flows to the
// addresses hinted for it leave past the tunnel. The name rules alone see none of the
// prefixes and countries the routes were laid from. Called before the observer is given to a resolver.
func (o *Observer) DecideExposureBy(exposure func(name string, hints []netip.Addr) bool) {
	o.exposure = exposure
}

// Exposed answers whether a name's flows leave past the tunnel to any of [hints].
func (o *Observer) Exposed(name string, hints []netip.Addr) bool {
	if o.exposure != nil {
		return o.exposure(name, hints)
	}
	return o.Direction(name) == DirectionBypass
}

// SetRules gives a running observer new rules. A route its name now sends elsewhere is
// taken back at once and the answers still held are laid the new way. A connection open
// to that address may break, having changed sides.
func (o *Observer) SetRules(rules Rules) {
	o.lockWrites()
	defer o.writes.Unlock()
	o.settle(func() {
		o.writeOpenLocked()
		o.rules.Store(&rules)
		now := o.now()
		o.forgetExpired(now)
		var moved []netip.Prefix
		var held []Answer
		for destination, decision := range o.installed {
			direction, matched := rules.Match(decision.name)
			if matched && direction == decision.Direction && direction != rules.Default {
				continue
			}
			delete(o.installed, destination)
			moved = append(moved, destination)
			// The route lasts as long as its longest answer, the names holding the address are replayed below.
			if _, recent := o.recent[destination]; !recent {
				held = append(held, Answer{Name: decision.name, Address: destination.Addr(), TTL: decision.Expires.Sub(now)})
			}
		}
		o.removeLocked(moved)
		clear(o.missed)
		for destination, recent := range o.recent {
			for _, name := range recent.names {
				if name.expires.After(now) {
					held = append(held, Answer{Name: name.name, Address: destination.Addr(), TTL: name.expires.Sub(now)})
				}
			}
		}
		wanted, _ := o.decideLocked(held, now, nil)
		o.route(wanted)
		if retainer, ok := o.router.(Retainer); ok {
			standing := make([]Route, 0, len(o.installed))
			for destination, decision := range o.installed {
				standing = append(standing, Route{Destination: destination, Direction: decision.Direction})
			}
			retainer.Retain(standing)
		}
	})
}

// remember keeps [answer] for as long as a program may hold it, within the
// bounds. Called with the mutex held.
func (o *Observer) remember(answer Answer, now time.Time) {
	destination := netip.PrefixFrom(answer.Address, answer.Address.BitLen())
	expires := now.Add(min(answer.TTL, dnswire.MaximumLifetime))
	recent, known := o.recent[destination]
	if !known && len(o.recent) >= mostRecentAddresses {
		o.forgetExpired(now)
		if len(o.recent) >= mostRecentAddresses {
			o.forgetSoonest()
		}
	}
	renewed := expires.After(recent.expires)
	if renewed {
		recent.expires = expires
	}
	named := slices.IndexFunc(recent.names, func(held heldName) bool { return held.name == answer.Name })
	switch {
	case named >= 0:
		if expires.After(recent.names[named].expires) {
			recent.names[named].expires = expires
		}
	case len(recent.names) == mostRecentNames:
		recent.names = append(slices.Delete(slices.Clone(recent.names), 0, 1), heldName{answer.Name, expires})
	default:
		recent.names = append(recent.names, heldName{answer.Name, expires})
	}
	o.recent[destination] = recent
	if renewed {
		o.note(destination, expires)
	}
}

// Called with the mutex held.
func (o *Observer) forgetExpired(now time.Time) {
	for {
		first, found := o.earliest()
		if !found || first.at.After(now) {
			return
		}
		heap.Pop(&o.expiring)
		delete(o.recent, first.destination)
	}
}

// Called with the mutex held.
func (o *Observer) forgetSoonest() {
	if first, found := o.earliest(); found {
		heap.Pop(&o.expiring)
		delete(o.recent, first.destination)
	}
}

// refuse installs one address's refusal once, under the lock. A failed one is not remembered.
func (o *Observer) refuse(wanted flowcond.Refusal, name string) (bool, error) {
	if o.blocker == nil {
		return false, nil
	}
	if _, already := o.refused[wanted]; already {
		return false, nil
	}
	var err error
	o.timed(func() { err = o.blocker.Refuse(wanted.Prefix, wanted.When) })
	if err != nil {
		return false, err
	}
	o.refused[wanted] = refusal{name: name}
	return true, nil
}

// refuseHeld installs the refusals [held] names for an answered address, whatever
// route the address takes. One that fails counts the answer as missed. Called with the mutex held.
func (o *Observer) refuseHeld(destination netip.Prefix, answer Answer, now time.Time, held []flowcond.Condition) {
	for _, when := range held {
		if _, err := o.refuse(flowcond.Refusal{Prefix: destination, When: when}, answer.Name); err != nil {
			o.miss(Decision{Destination: destination, Direction: DirectionBlock, Expires: now.Add(dnswire.Lifetime(answer.TTL))})
		}
	}
}

// markShared notes an answer that asks a held address the other way, on what
// holds it, and says whether it did. Called with the mutex held.
func (o *Observer) markShared(destination netip.Prefix, direction Direction) bool {
	plain := flowcond.Refusal{Prefix: destination}
	if refused, found := o.refused[plain]; found {
		if direction == DirectionBlock {
			return refused.shared
		}
		refused.shared = true
		o.refused[plain] = refused
		return true
	}
	decision, waiting, found := o.heldLocked(destination)
	if !found || decision.Direction == direction {
		return false
	}
	decision.shared = true
	if waiting != nil {
		waiting.wanted[waiting.index[destination]] = decision
	} else {
		o.installed[destination] = decision
	}
	return true
}

func (o *Observer) isExcluded(address netip.Addr) bool {
	return address.IsLoopback() || address.IsUnspecified() || slices.Contains(o.excluded, address)
}
