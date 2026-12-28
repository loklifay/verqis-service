package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"verqis-service/internal/dnsroute"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"
	"verqis-service/internal/zapret"
	"verqis.local/pqpsk"
)

// liveChange is what differs between the config a session runs and one it is
// given, in the parts a running session can take.
type liveChange struct {
	apps     bool
	rules    bool
	sites    bool
	document bool

	// server is another server under the same engine: address, resolvers and keys.
	server bool

	// size is the server's MTU alone, which the peer does not hear of.
	size bool

	// extras are the port hopping and the cover beside the engine.
	extras bool

	// bypass is the plan of the DPI bypass component beside the session.
	bypass bool

	// blockedApps are the programs kept off every network and their pauses.
	blockedApps bool
}

func (c liveChange) inBackend() bool {
	return c.rules || c.sites || c.document || c.server || c.size || c.extras
}

func noteServer(c *liveChange) { c.server = true }

// liveKeys mark the parts above. The digest differs with any change at all.
var liveKeys = map[string]func(*liveChange){
	"splitTunnelApps":     func(c *liveChange) { c.apps = true },
	"strictSplitTunnel":   func(c *liveChange) { c.apps = true },
	"blockedApps":         func(c *liveChange) { c.blockedApps = true },
	"blockedAppsUntil":    func(c *liveChange) { c.blockedApps = true },
	"domainRules":         func(c *liveChange) { c.rules = true },
	"splitTunnelSites":    func(c *liveChange) { c.sites = true },
	"splitTunnelType":     func(c *liveChange) { c.sites = true },
	"splitTunnelDefault":  func(c *liveChange) { c.rules = true },
	"xray_config_data":    func(c *liveChange) { c.document = true },
	"ssxray_config_data":  func(c *liveChange) { c.document = true },
	"sessionConfigDigest": func(*liveChange) {},
	// The manager reads these from its config, no engine does.
	"networkServers":   func(*liveChange) {},
	"networkBase":      func(*liveChange) {},
	"networkMoved":     func(*liveChange) {},
	"passedWays":       func(*liveChange) {},
	"description":      func(*liveChange) {},
	"sessionTerms":     func(*liveChange) {},
	"portHopping":      func(c *liveChange) { c.extras = true },
	"trafficCover":     func(c *liveChange) { c.extras = true },
	zapret.PlanKey:     func(c *liveChange) { c.bypass = true },
	"hostName":         noteServer,
	"sessionServerId":  noteServer,
	"sessionContainer": noteServer,
	"dns1":             noteServer,
	"dns2":             noteServer,
	"probedResolvers":  noteServer,
	"plainDnsNames":    noteServer,
	"serverResolvers":  noteServer,
	"mtu":              noteServer,
	"clientEntry":      noteServer,
	"pqPsk":            noteServer,
	"tunnelSubnets":    noteServer,
	"keptResolvers":    noteServer,

	// The client half of an AmneziaWG or WireGuard server: keys, address, obfuscation.
	"awg_config_data":       noteServer,
	"wireguard_config_data": noteServer,
}

// liveChangeBetween answers false where the configs differ in anything a
// session reads once, or where the list of programs turns on, off or around:
// that lays the whole session differently.
func liveChangeBetween(running, next map[string]any) (liveChange, bool) {
	live := func(key string) bool { return liveKeys[key] != nil }
	if !reflect.DeepEqual(withoutKeys(running, live), withoutKeys(next, live)) || programsTurn(running, next) {
		return liveChange{}, false
	}
	var change liveChange
	for key, note := range liveKeys {
		switch {
		case reflect.DeepEqual(running[key], next[key]):
		case onlySizeDiffers(key, running[key], next[key]):
			change.size = true
		default:
			note(&change)
		}
	}
	change.size = change.size && !change.server
	return change, true
}

// onlySizeDiffers answers it for the client half [key] of a WireGuard or AmneziaWG server.
func onlySizeDiffers(key string, running, next any) bool {
	if key != "awg_config_data" && key != "wireguard_config_data" {
		return false
	}
	was, readsWas := running.(map[string]any)
	is, readsIs := next.(map[string]any)
	size := func(key string) bool { return key == "mtu" }
	return readsWas && readsIs && reflect.DeepEqual(withoutKeys(was, size), withoutKeys(is, size))
}

// withoutKeys is a copy of [document] less the keys [dropped] names.
func withoutKeys(document map[string]any, dropped func(key string) bool) map[string]any {
	kept := maps.Clone(document)
	maps.DeleteFunc(kept, func(key string, _ any) bool { return dropped(key) })
	return kept
}

// programsTurn answers whether the list of programs turns on, off or around.
func programsTurn(running, next map[string]any) bool {
	was, is := appSplitOf(running), appSplitOf(next)
	return was.Mode != is.Mode || was.Wanted() != is.Wanted()
}

// LiveWait names what keeps a config off a live session until a reconnect,
// in the words both platforms answer with. Empty when nothing is known.
type LiveWait string

const (
	WaitsRulesSwitch  LiveWait = "rules_switch"
	WaitsAppMode      LiveWait = "app_mode"
	WaitsNameRefusal  LiveWait = "name_refusal"
	WaitsResolver     LiveWait = "resolver"
	WaitsLocalNetwork LiveWait = "local_network"
	WaitsDNS          LiveWait = "dns"
	WaitsIPv6         LiveWait = "ipv6"
	WaitsEngine       LiveWait = "engine"
	WaitsServer       LiveWait = "server"
	WaitsOther        LiveWait = "other"
)

// liveWaits is the order a config waiting for several reasons is named by.
var liveWaits = []LiveWait{
	WaitsRulesSwitch, WaitsAppMode, WaitsNameRefusal, WaitsResolver, WaitsLocalNetwork,
	WaitsDNS, WaitsIPv6, WaitsEngine, WaitsServer, WaitsOther,
}

// waitingKeys name the keys a live session never takes by what they change.
var waitingKeys = map[string]LiveWait{
	"appSplitTunnelType":     WaitsAppMode,
	"bypassLocalNetwork":     WaitsLocalNetwork,
	"localNetworks":          WaitsLocalNetwork,
	"connectedLocalNetworks": WaitsLocalNetwork,
	"localNetworkRoutes":     WaitsLocalNetwork,
	"dnsTransport":           WaitsDNS,
	"systemDns":              WaitsDNS,
	"resolveBypassLocally":   WaitsDNS,
	"tunnelOnlyDns":          WaitsDNS,
	"resolverRules":          WaitsDNS,
	"dnsRecords":             WaitsDNS,
	"ipv6Mode":               WaitsIPv6,
	"protocol":               WaitsEngine,
	"proxy":                  WaitsEngine,
}

// LiveAnswer is what a live session made of a config it was given.
type LiveAnswer struct {
	Applied bool

	// FlowsDropped: the session took it by raising its way out anew, so the
	// connections open before it reopened under the new config.
	FlowsDropped bool

	// WaitsFor is why a config not applied waits for a reconnect.
	WaitsFor LiveWait
}

func waits(reason LiveWait) LiveAnswer { return LiveAnswer{WaitsFor: reason} }

// firstWait is the one of [a] and [b] named first by [liveWaits].
func firstWait(a, b LiveWait) LiveWait {
	if a == "" {
		return b
	}
	if b == "" || slices.Index(liveWaits, a) <= slices.Index(liveWaits, b) {
		return a
	}
	return b
}

// waitingFor names why [liveChangeBetween] refused [next] over [running].
func waitingFor(running, next map[string]any) LiveWait {
	if crossesEngines(running, next) {
		running, next = inCommonForm(running), inCommonForm(next)
	}
	var found LiveWait
	for _, document := range []map[string]any{running, next} {
		for key := range document {
			if _, live := liveKeys[key]; live || reflect.DeepEqual(running[key], next[key]) {
				continue
			}
			reason, named := waitingKeys[key]
			if !named {
				reason = WaitsOther
			}
			found = firstWait(found, reason)
		}
	}
	if programsTurn(running, next) {
		found = firstWait(found, WaitsAppMode)
	}
	if found == "" {
		return WaitsOther
	}
	return found
}

// Reconfigure gives the live session [raw] and answers what it made of it. A
// session takes a config whole or not at all.
func (m *Manager) Reconfigure(raw []byte) (LiveAnswer, error) {
	return m.reconfigureFrom(nil, raw)
}

// reconfigureFrom is [Manager.Reconfigure] for a change worked out from
// [from]: a session that has left it meanwhile takes nothing.
func (m *Manager) reconfigureFrom(from *workedOut, raw []byte) (LiveAnswer, error) {
	m.reconfiguring.Lock()
	defer m.reconfiguring.Unlock()
	m.mutex.Lock()
	active, current, starting, session, token := m.active, m.config, m.starting, m.sessions, m.intent
	m.mutex.Unlock()
	if active == nil || starting || active.Snapshot().State != StateConnected {
		return LiveAnswer{}, nil
	}
	m.mutex.Lock()
	stands := m.active == active && m.standsLocked(from)
	m.mutex.Unlock()
	if !stands {
		return LiveAnswer{}, nil
	}
	running, readsRunning := jsondoc.Decode(current)
	next, readsNext := jsondoc.Decode(raw)
	if !readsRunning || !readsNext {
		return waits(WaitsOther), nil
	}
	raw = keptNetworkBase(running, next, raw)
	if familyChangeBetween(running, next) {
		taken, err := m.takeFamily(active, current, session, token, raw)
		if !taken {
			return waits(WaitsServer), err
		}
		return LiveAnswer{Applied: true, FlowsDropped: true}, err
	}
	change, ok := liveChangeBetween(running, next)
	if !ok {
		return waits(waitingFor(running, next)), nil
	}
	lists, apart := active.(takesListsApart)
	if !apart || !change.server && !change.size || !change.rules && !change.sites {
		return m.takeLive(active, current, session, token, raw, change)
	}
	between := withListsOf(next, running)
	if wait, err := lists.listsWait(between, next); wait != "" || err != nil {
		return waits(wait), err
	}
	moved, err := json.Marshal(between)
	if err != nil {
		return LiveAnswer{}, err
	}
	server, _ := liveChangeBetween(running, between)
	answer, err := m.takeLive(active, current, session, token, moved, server)
	if err != nil || !answer.Applied {
		return answer, err
	}
	newLists, _ := liveChangeBetween(between, next)
	taken, err := m.giveLive(active, moved, session, token, raw, newLists)
	if taken.Applied {
		taken.FlowsDropped = taken.FlowsDropped || answer.FlowsDropped
		return taken, err
	}
	m.undoServer(active, moved, session, token, current, server)
	return taken, err
}

// undoServer returns the session from [moved] to [current] after its lists were refused.
func (m *Manager) undoServer(active backend, moved []byte, session, token int, current []byte, change liveChange) {
	stands := func() bool {
		m.mutex.Lock()
		defer m.mutex.Unlock()
		return m.active == active && m.sessions == session && !m.supersededLocked(token) && bytes.Equal(m.config, moved)
	}
	if !stands() {
		return
	}
	back, err := m.giveLive(active, moved, session, token, current, change)
	if back.Applied || !stands() {
		return
	}
	if err == nil {
		err = errNotPutBack
	}
	m.raiseAsBefore(session, moved, current, err)
}

// raiseAsBefore raises the session again on [current] in place of [standing], or
// takes it down as broken by [err].
func (m *Manager) raiseAsBefore(session int, standing, current []byte, err error) {
	m.mutex.Lock()
	if m.sessions == session && bytes.Equal(m.config, standing) {
		m.config = current
	}
	m.mutex.Unlock()
	logging.Printf("a server change failed and left the session part on each server: %v", err)
	if _, raised := m.restartInto(workedOut{config: current}, current, "a server change could not be undone"); !raised {
		m.sessionEnds(session, EndFailed, err)
		m.takeDownBroken(session, err)
	}
}

// takesListsApart is a backend that moves to another server and takes new lists one after the
// other. listsWait names beforehand why the lists of [next] would wait on the server of [between].
type takesListsApart interface {
	listsWait(between, next map[string]any) (LiveWait, error)
}

func (c *Controller) listsWait(between, next map[string]any) (LiveWait, error) {
	c.mutex.Lock()
	owned := c.routing.OwnsRoutes()
	c.mutex.Unlock()
	was, err := routingWithCountriesUnder(between, owned)
	if err != nil {
		return WaitsOther, err
	}
	is, err := routingWithCountriesUnder(next, owned)
	if err != nil {
		return WaitsOther, err
	}
	return listsWaitBetween(routeTableOf(between, was), routeTableOf(next, is))
}

// listsWaitBetween names why the lists of [following] wait for a start, or nothing
// when a session under [table] can take them.
func listsWaitBetween(table, following routeTable) (LiveWait, error) {
	if wait := listsWait(table.routing, following.routing); wait != "" {
		return wait, nil
	}
	if !setsMove(table, following) {
		return "", nil
	}
	if !table.routing.OwnsRoutes() || following.allowedErr != nil {
		return WaitsOther, following.allowedErr
	}
	return "", nil
}

// withListsOf is [document] under the rules and sites of [lists], which its digest then names.
func withListsOf(document, lists map[string]any) map[string]any {
	mixed := withoutKeys(document, isListKey)
	maps.Copy(mixed, withoutKeys(lists, func(key string) bool { return !isListKey(key) }))
	return mixed
}

func isListKey(key string) bool {
	note := liveKeys[key]
	if note == nil {
		return false
	}
	var change liveChange
	note(&change)
	return change.rules || change.sites || key == "sessionConfigDigest"
}

// takeLive is [Manager.giveLive] raising the session again on [current] where the
// engine could not go back to it.
func (m *Manager) takeLive(
	active backend, current []byte, session, token int, raw []byte, change liveChange,
) (LiveAnswer, error) {
	answer, err := m.giveLive(active, current, session, token, raw, change)
	if errors.Is(err, errNotPutBack) {
		m.raiseAsBefore(session, current, current, err)
	}
	return answer, err
}

// giveLive gives the live session [raw], which differs from [current] by [change].
func (m *Manager) giveLive(
	active backend, current []byte, session, token int, raw []byte, change liveChange,
) (LiveAnswer, error) {
	var answer LiveAnswer
	if change.inBackend() {
		var err error
		answer, err = active.reconfigure(m.intentContext(token), raw, change)
		if err != nil {
			return LiveAnswer{}, err
		}
		if !answer.Applied {
			return answer, nil
		}
	}

	m.mutex.Lock()
	if m.active != active || m.sessions != session || !bytes.Equal(m.config, current) {
		m.mutex.Unlock()
		return LiveAnswer{}, nil
	}
	m.config = raw
	m.mutex.Unlock()

	if change.server {
		m.mutex.Lock()
		m.silence.forget()
		m.mutex.Unlock()
		m.killSwitch.TunnelUp(m.killSwitchStateOf(active))
		m.KickDpi()
	} else if change.document || change.bypass {
		m.KickDpi()
	}
	if change.apps {
		m.killSwitch.TunnelUp(m.killSwitchStateOf(active))
		if err := m.applyAppSplit(active, session); err != nil {
			m.failSplitTunnel(err, session)
			return LiveAnswer{}, err
		}
	}
	if change.blockedApps {
		m.applyAppBlock(active)
	}
	m.rememberSession()
	m.emitState()
	logging.Printf("the session took a new config while up")
	return LiveAnswer{Applied: true, FlowsDropped: answer.FlowsDropped}, nil
}

func (c *proxyController) reconfigure(context.Context, []byte, liveChange) (LiveAnswer, error) {
	return waits(WaitsEngine), nil
}

// reconfigure gives the running session new rules and sites: the peer, the
// routes, the ways past the tunnel and the filters beside them all move. A
// session whose routes the tunnel service laid itself waits for a start.
func (c *Controller) reconfigure(_ context.Context, raw []byte, change liveChange) (LiveAnswer, error) {
	if change.size {
		taken, err := c.takeSize(raw)
		if err != nil {
			return LiveAnswer{}, err
		}
		change.server = !taken
	}
	if change.server {
		if change.rules || change.sites {
			return waits(WaitsServer), nil
		}
		taken, err := c.takeServer(raw)
		if !taken {
			return waits(WaitsServer), err
		}
		return LiveAnswer{Applied: true, FlowsDropped: true}, err
	}
	if change.rules || change.sites {
		if wait, err := c.takeLists(raw, change); wait != "" || err != nil {
			return waits(wait), err
		}
	}
	if change.extras {
		c.takeExtras(raw)
	}
	return LiveAnswer{Applied: true}, nil
}

func (c *Controller) takeExtras(raw []byte) {
	plan, cover := HopPlanFrom(raw), TrafficCoverFrom(raw)
	c.mutex.Lock()
	hopping, covering := plan != c.hopPlan, !reflect.DeepEqual(cover, c.coverProfile)
	c.mutex.Unlock()
	if hopping {
		c.setHopPlan(plan)
	}
	if covering {
		c.setCoverPlan(cover)
	}
}

// takeLists gives the running session new rules and sites, or names why not.
// A set that did not all go in is laid again once the session holds its lists.
func (c *Controller) takeLists(raw []byte, change liveChange) (LiveWait, error) {
	wait, short, err := c.moveLists(raw, change)
	if short != nil {
		c.oweLays(short.generation, short.adapter)
	}
	return wait, err
}

// shortLay is a session whose routes a live change laid only partly.
type shortLay struct {
	generation int
	adapter    tunnelRoutes
}

// tunnelRoutes is what a session lays on its adapter, replaceable in tests.
type tunnelRoutes interface {
	SetRoutes(prefixes []netip.Prefix, metric uint32, current func() bool) (int, error)
	RemoveRoutes(prefixes []netip.Prefix, metric uint32) ([]netip.Prefix, error)
}

// moveLists holds [Controller.laying] from the routes the session holds to the
// lists it then holds, so a retry lays only what the lists name by then. It
// answers why the lists wait for a start, or nothing once they are taken.
func (c *Controller) moveLists(raw []byte, change liveChange) (LiveWait, *shortLay, error) {
	c.mutex.Lock()
	owned := c.routing.OwnsRoutes()
	c.mutex.Unlock()
	document, _ := jsondoc.Decode(raw)
	next, err := routingWithCountriesUnder(document, owned)
	if err != nil {
		logging.Printf("name routing: the new rules are not taken: %v", err)
		return WaitsOther, nil, err
	}
	c.laying.Lock()
	defer c.laying.Unlock()
	following := routeTableOf(document, next)
	c.mutex.Lock()
	running, observer, table := c.routing, c.observer, c.table
	generation, luid := c.generation, c.luid
	c.mutex.Unlock()
	if wait, err := listsWaitBetween(table, following); wait != "" || err != nil {
		return wait, nil, err
	}
	moves := setsMove(table, following)
	var short *shortLay
	if moves {
		if luid == 0 {
			return WaitsOther, nil, nil
		}
		adapter, laid, err := c.moveSites(generation, running, next, table.allowed, following.allowed)
		if err != nil {
			return WaitsOther, nil, err
		}
		if !laid {
			short = &shortLay{generation: generation, adapter: adapter}
		}
	}
	// After the routes: a country leaving the refusals stays closed until they stand.
	c.moveRefusals(generation, running, next)
	if change.rules && observer != nil {
		observer.SetRules(next.Rules)
	}
	c.mutex.Lock()
	if c.generation != generation {
		c.mutex.Unlock()
		return WaitsOther, nil, nil
	}
	c.routing = next
	c.table = following
	physical, names := c.physical, c.names
	c.mutex.Unlock()
	if names != nil {
		names.SetZones(next.localZones())
	}
	if moves {
		// The kill switch's ways out and the gate's open addresses follow.
		c.noteAdapter(generation, luid, bypassPermits(next, physical))
	}
	return "", short, nil
}

// setsMove answers whether [following] gives the peer, the tunnel's routes or the
// ways past it another set than [table]: sites, countries and a first name
// answered into an including list all do.
func setsMove(table, following routeTable) bool {
	return !slices.Equal(table.allowed, following.allowed) ||
		!slices.Equal(table.routing.TunnelPrefixes, following.routing.TunnelPrefixes) ||
		!slices.Equal(table.routing.BypassPrefixes, following.routing.BypassPrefixes)
}

// refusalStep is what the refusal set does as a session takes new rules.
type refusalStep int

const (
	refusalsStay refusalStep = iota
	refusalsReplaced
	refusalsReleased
)

// refusalStepBetween answers it for the addresses and countries. The names refused
// are the same on both sides.
func refusalStepBetween(running, next NameRouting) refusalStep {
	switch {
	case !next.Refuses() && running.Refuses():
		return refusalsReleased
	case !next.Refuses(),
		running.Refuses() && slices.Equal(running.RefusedPrefixes, next.RefusedPrefixes) &&
			slices.Equal(running.HeldRefusals, next.HeldRefusals):
		return refusalsStay
	default:
		return refusalsReplaced
	}
}

// moveRefusals gives the refusal set what [next] refuses. A failure leaves the
// earlier set standing and fails the rules, as at the start.
func (c *Controller) moveRefusals(generation int, running, next NameRouting) {
	switch refusalStepBetween(running, next) {
	case refusalsStay:
	case refusalsReleased:
		c.refusals.ReleaseFor(func() bool { return c.current(generation) })
		note(c, generation, &c.refusalsFailed, false)
	default:
		c.applyRefusals(generation, next.refusals(), true)
	}
}

// moveSites carries the session onto the sites and countries of [next] without
// a gap: the peer accepts both [was] and [is] while the routes move, then [is] alone.
// It answers the adapter and whether every route [next] adds went in.
func (c *Controller) moveSites(
	generation int, running, next NameRouting, was, is []netip.Prefix,
) (*route.Adapter, bool, error) {
	adapter, err := route.Find(Name, adapterWait)
	if err != nil {
		return nil, false, err
	}
	c.mutex.Lock()
	peer, physical := c.installation.Server, c.physical
	c.mutex.Unlock()

	engine := c.liveEngine(generation)
	if err := engine.Set(allowedLines(peer, slices.Concat(was, is))); err != nil {
		return nil, false, err
	}
	acting, laid, err := c.moveTunnelRoutes(generation, adapter, running, next)
	if err != nil {
		return nil, false, err
	}
	current := func() bool { return c.current(generation) }
	if bypass := c.sessionBypass(next, physical); len(bypass) > 0 || c.bypass.Count() > 0 {
		if !physical.Interface().Found() {
			if found, err := route.PhysicalInterface(adapter.LUID()); err != nil {
				logging.Printf("name routing: nothing leaves this machine past the tunnel: %v", err)
				acting = false
			} else {
				physical = found.WithLocalRoutes(next.LocalRoutes)
				c.mutex.Lock()
				c.physical = physical
				c.mutex.Unlock()
				bypass = c.sessionBypass(next, physical)
			}
		}
		_, stranded, err := c.layBypass(physical, bypass, current)
		if errors.Is(err, route.ErrSessionEnded) {
			return nil, false, err
		} else if err != nil {
			logging.Printf("name routing: the ways past the tunnel did not all move: %v", err)
			acting, laid = false, false
		}
		if !c.closeStranded(generation, next, stranded) {
			acting, laid = false, false
		}
	}
	if err := engine.Set(allowedLines(peer, is)); err != nil {
		logging.Printf("name routing: the peer still accepts the sites it no longer routes: %v", err)
		acting = false
	}
	if !acting {
		c.noteNameRouting(generation, dnsroute.RoutingFailed)
	}
	return adapter, laid, nil
}

// moveTunnelRoutes lays the routes on the tunnel [next] adds before taking off
// those it drops, and owes one that would not come off. The error is only
// [route.ErrSessionEnded].
func (c *Controller) moveTunnelRoutes(
	generation int, adapter tunnelRoutes, running, next NameRouting,
) (moved, laid bool, err error) {
	return c.moveRoutes(generation, adapter, running.TunnelPrefixes, next.TunnelPrefixes,
		running.Metric(), next.Metric())
}

// moveRoutes moves the adapter from the routes [running] at [was] to [next] at
// [is], on the terms of [Controller.moveTunnelRoutes].
func (c *Controller) moveRoutes(
	generation int, adapter tunnelRoutes, running, next []netip.Prefix, was, is uint32,
) (moved, laid bool, err error) {
	moved, laid = true, true
	current := func() bool { return c.current(generation) }
	fresh, stale := route.Difference(running, next)
	c.staleRoutes.forgive(next)
	if _, err := adapter.SetRoutes(fresh, is, current); errors.Is(err, route.ErrSessionEnded) {
		return false, false, err
	} else if err != nil {
		logging.Printf("name routing: routes the session now names did not all go in: %v", err)
		moved, laid = false, false
	}
	if stayed, err := adapter.RemoveRoutes(stale, was); err != nil {
		logging.Printf("name routing: routes the session no longer names stayed: %v", err)
		moved = false
		c.staleRoutes.owe(stayed, func(prefixes []netip.Prefix) []netip.Prefix {
			left, _ := adapter.RemoveRoutes(prefixes, was)
			return left
		}, current)
	}
	return moved, laid, nil
}

// allowedLines replaces what the peer accepts, touching nothing else of it.
func allowedLines(peer pqpsk.Key, prefixes []netip.Prefix) string {
	var lines strings.Builder
	fmt.Fprintf(&lines, "public_key=%s\nupdate_only=true\nreplace_allowed_ips=true\n", peer.Hex())
	for _, prefix := range prefixes {
		fmt.Fprintf(&lines, "allowed_ip=%s\n", prefix)
	}
	return lines.String()
}

// onlyListsDiffer answers whether [next] differs from [running] in its rules,
// its sites and the list's mode alone.
func onlyListsDiffer(running, next NameRouting) bool {
	return listsWait(running, next) == ""
}

// listsWait names why [next] waits for a start, or nothing when the session can
// move onto it.
func listsWait(running, next NameRouting) LiveWait {
	switch {
	case running.OwnsRoutes() != next.OwnsRoutes():
		return WaitsRulesSwitch
	case running.RoutesNames() != next.RoutesNames() || running.NeedsResolver() != next.NeedsResolver():
		return WaitsResolver
	case !reflect.DeepEqual(refusalsOf(running.Rules), refusalsOf(next.Rules)):
		return WaitsNameRefusal
	case running.Rules.AnyBypass() != next.Rules.AnyBypass():
		return WaitsOther
	case !next.OwnsRoutes() && running.Rules.Default != next.Rules.Default:
		return WaitsRulesSwitch
	}
	running.Rules, next.Rules = dnsroute.Rules{}, dnsroute.Rules{}
	running.IncludedOnly, next.IncludedOnly = false, false
	running.SplitSites, next.SplitSites = false, false
	running.Kept, next.Kept = false, false
	running.TunnelPrefixes, next.TunnelPrefixes = nil, nil
	running.BypassPrefixes, next.BypassPrefixes = nil, nil
	running.RefusedPrefixes, next.RefusedPrefixes = nil, nil
	running.Countries, next.Countries = nil, nil
	running.HeldRefusals, next.HeldRefusals = nil, nil
	running.HeldCountries, next.HeldCountries = nil, nil
	if reflect.DeepEqual(running, next) {
		return ""
	}
	return WaitsOther
}

func refusalsOf(rules dnsroute.Rules) []dnsroute.Rule {
	var refusals []dnsroute.Rule
	for _, rule := range rules.List {
		if rule.Direction == dnsroute.DirectionBlock {
			refusals = append(refusals, rule)
		}
	}
	return refusals
}

// reconfigure gives the running core the new document under the same adapter, stack
// and inbound, another server's too: its outbounds swapped where only they differ,
// else the core restarted. A session whose routes moved waits for a start.
func (c *xrayController) reconfigure(ctx context.Context, raw []byte, change liveChange) (LiveAnswer, error) {
	if change.rules || change.sites {
		return waits(WaitsEngine), nil
	}
	// Hopping and cover are the WireGuard engine's.
	if !change.server && !change.document {
		return LiveAnswer{Applied: true}, nil
	}
	c.mutex.Lock()
	session, generation := c.session, c.generation
	c.mutex.Unlock()
	if session == nil {
		return LiveAnswer{}, nil
	}
	hop, err := xrayHopFrom(ctx, raw)
	if err != nil {
		return LiveAnswer{}, err
	}
	// The inbound the stack dials stays.
	config, err := xray.Parse(raw, xray.Params{
		Context: ctx, Inbound: session.Inbound(), ThroughEntry: hop != nil, Resolved: session.Resolved(),
	})
	if err != nil {
		return LiveAnswer{}, err
	}
	config.Hop, config.HopIdentity = hop, entryBlockOf(raw)
	routes, err := xrayIncludedRoutes(raw, config.DNS)
	if err != nil {
		return LiveAnswer{}, err
	}
	if len(routes) > 0 {
		config.Routes = routes
		config.RouteMetric = fallbackRouteMetric
	}
	config.LocalRoutes = xrayLocalRoutes(raw)
	running := c.excludeAhead(generation, config.Endpoints)
	dropped, err := takeDocument(session, config)
	c.mutex.Lock()
	if c.generation == generation {
		c.endpoints = running
		if err == nil {
			c.endpoint, c.endpoints = config.Endpoint, config.Endpoints
		}
	}
	c.mutex.Unlock()
	if errors.Is(err, xray.ErrNeedsRestart) {
		return waits(WaitsEngine), nil
	}
	if err != nil {
		return LiveAnswer{}, err
	}
	if !session.NetworkRead() {
		c.oweMove(generation)
	}
	return LiveAnswer{Applied: true, FlowsDropped: dropped}, nil
}

// documentTaker is the running session as [takeDocument] sees it, replaceable in tests.
type documentTaker interface {
	Swap(config *xray.Config) (dropped bool, err error)
	Reload(config *xray.Config) error
}

// takeDocument swaps the outbounds [config] changes in the running core, or restarts the
// core on its document where a swap does not take it, and answers whether flows were dropped.
func takeDocument(session documentTaker, config *xray.Config) (bool, error) {
	dropped, err := session.Swap(config)
	if err == nil {
		return dropped, nil
	}
	if !errors.Is(err, xray.ErrBeyondOutbounds) {
		logging.Printf("xray: the outbounds did not swap in the running core, it restarts: %v", err)
	}
	return true, session.Reload(config)
}

// excludeAhead has the DPI bypass leave alone the servers of [next] the running document does
// not dial, before the core does. It answers the servers excluded until then.
func (c *xrayController) excludeAhead(generation int, next []netip.Addr) []netip.Addr {
	c.mutex.Lock()
	running := c.endpoints
	fresh := slices.DeleteFunc(slices.Clone(next), func(address netip.Addr) bool {
		return slices.Contains(running, address)
	})
	ahead := len(fresh) > 0 && c.generation == generation && c.OnServersAhead != nil
	if ahead {
		c.endpoints = slices.Concat(running, fresh)
	}
	tell := c.OnServersAhead
	c.mutex.Unlock()
	if ahead {
		tell()
	}
	return running
}
