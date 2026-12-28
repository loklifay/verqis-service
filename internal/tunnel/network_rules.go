package tunnel

import (
	"path/filepath"
	"time"

	"verqis-service/internal/logging"
	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
)

func networkRulesPath(data string) string { return filepath.Join(data, "networks.json") }

// RestoreNetworkRules runs before any client can state the rules: a read that
// lost to a client's rules would bring back the old ones. Rules that would not
// read decide nothing until a later read or the client states them.
func (m *Manager) RestoreNetworkRules() {
	m.rules.Unread()
	if m.takeStoredRules() {
		return
	}
	m.reread(func() bool {
		if !m.takeStoredRules() {
			return false
		}
		m.rememberSession()
		m.networkSettled()
		return true
	})
}

// takeStoredRules answers false only for a read worth another try. Rules the
// client stated meanwhile win over the stored ones.
func (m *Manager) takeStoredRules() bool {
	rules, err := m.rulesStore.Read()
	if err != nil {
		logging.Printf("network rules: the stored rules could not be read, none acts until they are: %v", err)
		return false
	}
	if m.rules.Restore(rules) && !rules.Empty() {
		logging.Printf("network rules: %d trusted networks restored", len(rules.Trusted))
	}
	return true
}

// WatchNetwork subscribes to network changes for the life of the process and takes
// a first decision after the settling delay, as a machine that booted away from
// home sees no change to react to.
func (m *Manager) WatchNetwork() {
	m.startNetworkWatch()
	m.startReachabilityWatch()
	m.passes.await(func() { m.settleNetwork() })
	// Through the watch, so a stop inside the settling delay cancels it.
	m.mutex.Lock()
	m.returnOwed = owedStart{owed: true, token: m.intent}
	watch := m.watch
	m.mutex.Unlock()
	if watch != nil {
		watch.schedule(m.networkSettled)
	}
}

// StopNetworkWatch lets go of the watches as the service stops, once the pass
// under way has acted.
func (m *Manager) StopNetworkWatch() {
	m.stopNetworkWatch()
	m.passes.close()
	m.stopReachabilityWatch()
}

// SetNetworkRules stores the client's rules and has the network judged by them at once. The caller does not wait for
// the judgement, as a silent router holds it for seconds.
func (m *Manager) SetNetworkRules(rules netrules.Rules) {
	if !m.putNetworkRules(rules) {
		return
	}
	go func() {
		defer logging.Recover("judging the network by the new rules")
		m.judgeByRules()
	}()
}

// putNetworkRules answers whether the network is still judged, false once the service stops.
func (m *Manager) putNetworkRules(rules netrules.Rules) bool {
	// One change at a time keeps the rules in force and the ones written down the same.
	m.rulesChange.Lock()
	// Between two passes, never between a pass's decision and what it does about it.
	set := func() { m.rules.SetRules(rules) }
	open := m.passes.await(set)
	if !open {
		set()
	}
	_ = m.rulesWrites.Put(func() error { return m.rulesStore.Save(rules) })
	m.rulesChange.Unlock()
	m.rememberSession()
	m.emitState()
	return open
}

func (m *Manager) judgeByRules() {
	m.passes.await(func() { m.applyNetworkRules() })
}

func (m *Manager) NetworkRules() netrules.Rules { return m.rules.Rules() }

// CurrentNetwork is where the machine stood when last read, which is what the rules
// decided on.
func (m *Manager) CurrentNetwork() netid.Network {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.network
}

// rememberSession writes down the config a boot with no client may have to
// raise, for a network rule or for "reconnect automatically", and removes it
// when neither applies.
func (m *Manager) rememberSession() { m.writeSession(m.decideSession()) }

// sessionDecision is what the session store should hold, numbered in the order
// it was read.
type sessionDecision struct {
	number uint64
	raw    []byte
	keep   bool
}

func (m *Manager) decideSession() sessionDecision {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.decideSessionLocked()
}

func (m *Manager) decideSessionLocked() sessionDecision {
	m.sessionDecided++
	return sessionDecision{
		number: m.sessionDecided,
		raw:    m.config,
		keep:   m.returnWanted || !m.rules.Rules().Empty() || m.returnPendingLocked(),
	}
}

// writeSession acts on [decision] outside mutex, as DPAPI and a disk sync must
// not hold the session. A later decision that has acted already wins, so a stop's
// clear is not undone by the save of the start it overtook.
func (m *Manager) writeSession(decision sessionDecision) {
	m.sessionWrites.Lock()
	defer m.sessionWrites.Unlock()
	if decision.number < m.sessionWritten {
		return
	}
	m.sessionWritten = decision.number

	// A failed write is owed and logged by the store.
	if !decision.keep {
		_ = m.lastSession.Clear()
		return
	}
	// An empty config means nothing was raised this run, the saved one stays.
	if len(decision.raw) == 0 {
		return
	}
	_ = m.lastSession.Save(decision.raw)
}

// returnSessionIfWanted raises the last session on a service that came back with no
// client, only where no network rule governs the machine. [token] is the one the
// return was owed under.
func (m *Manager) returnSessionIfWanted(token int) {
	raw := m.sessionToReturn(token)
	if len(raw) == 0 {
		m.returnSettled()
		return
	}
	logging.Printf("session: raising the tunnel that was up before the restart")
	go func() {
		defer logging.Recover("returning the session after a restart")
		defer m.returnSettled()
		if err := m.startUnattended(raw, originReturn, token); err != nil {
			logging.Printf("session: the tunnel did not come back: %v", err)
			m.oweAgain(&m.returnOwed, token, err, "the return of the session")
			m.emitState()
		}
	}()
}

// retryRefusedAdapter owes an unattended start another try: in the first
// minutes after boot Windows refuses the adapter. A rule decides again by
// itself, the return and the end of a pause are owed.
func (m *Manager) retryRefusedAdapter(origin startOrigin) {
	m.retryUnattended(origin, &m.adapterRetry, "the adapter was refused")
}

// retryUnanswered owes a few more tries to a return or the end of a pause whose server never answered the
// first handshake. On an unchanged network nothing else asks again.
func (m *Manager) retryUnanswered(origin startOrigin) {
	m.retryUnattended(origin, &m.unansweredRetry, "the server did not answer the session raised again")
}

func (m *Manager) retryUnattended(origin startOrigin, retry *adapterRetry, what string) {
	m.mutex.Lock()
	wait, again := retry.next(time.Now())
	watch := m.watch
	if owed := m.owedOf(origin); owed != nil && !m.supersededLocked(m.originToken) {
		*owed = owedStart{owed: true, token: m.originToken, awaitsMove: !again}
		if again && watch != nil {
			owed.due, owed.wait = time.Now().Add(wait), wait
		}
	}
	m.mutex.Unlock()

	uptime := sinceBoot().Round(time.Second)
	if !again || watch == nil {
		logging.Printf("%s %v after boot; not asking again before the network changes", what, uptime)
		return
	}
	logging.Printf("%s %v after boot; asking again in %v", what, uptime, wait)
	watch.scheduleAfter(wait, m.networkSettled)
	m.emitState()
}

// sessionToReturn is the last session if no rule is in charge, nothing is
// paused, no tunnel is up, and the client left "reconnect automatically" on.
func (m *Manager) sessionToReturn(token int) []byte {
	if !m.rules.Rules().Empty() {
		return nil
	}
	if !m.paused.deadline().IsZero() {
		return nil
	}
	if m.tunnelRunning() {
		return nil
	}
	raw, err := m.lastSession.Read()
	if err != nil {
		logging.Printf("session: the remembered tunnel could not be read: %v", err)
		m.oweUnreadSession(&token)
		return nil
	}
	m.sessionRereads.Store(0)
	if len(raw) == 0 || !ReconnectOnNetworkChange(raw) {
		return nil
	}
	return raw
}

// oweUnreadSession asks for another network pass once a remembered session
// that would not read may read: a return, decided under [returning], is owed
// again, a rule's raise stays owed by itself.
func (m *Manager) oweUnreadSession(returning *int) {
	wait := m.storeRetry.Wait(int(m.sessionRereads.Add(1) - 1))
	m.mutex.Lock()
	if returning != nil {
		m.returnOwed = owedStart{owed: true, token: *returning}
	}
	watch := m.watch
	m.mutex.Unlock()
	if watch == nil {
		return
	}
	logging.Printf("session: reading the remembered tunnel again in %v", wait)
	watch.scheduleAfter(wait, m.networkSettled)
}

// tunnelRunning counts a start waiting for a network: to the rules and the
// return it is a tunnel already asked for.
func (m *Manager) tunnelRunning() bool {
	if m.holding() {
		return true
	}
	active := m.activeBackend()
	if active == nil {
		return false
	}
	switch active.Snapshot().State {
	case StateDisconnected, StateDisconnecting:
		return false
	default:
		return true
	}
}

// applyNetworkRules reads where the machine is standing and does what the rules
// say about it, answering whether it did anything.
func (m *Manager) applyNetworkRules() bool {
	return m.actOnNetworkRules(m.refreshNetwork())
}

// actOnNetworkRules acts on a network already read. A pause outranks it: the rules
// must not break the promise to stay down until the pause ends.
func (m *Manager) actOnNetworkRules(moved bool) bool {
	if !m.paused.deadline().IsZero() {
		return false
	}

	current := m.CurrentNetwork()
	action := m.rules.Decide(current, m.tunnelToRules())
	switch action {
	case netrules.Lower:
		logging.Printf("network rules: %v is trusted, taking the tunnel down", current)
		m.lowerUnasked()
		m.emitState()
		return true
	case netrules.Raise:
		return m.raiseByRule(current)
	}
	if !m.tunnelRunning() && m.rules.Rules().Trusts(current) {
		m.letGo()
	}

	if moved {
		logging.Printf("network rules: %v, nothing to do", current)
		m.emitState()
		if m.tunnelRunning() {
			m.scheduleServerSwitch()
		}
	}
	return false
}

// raiseByRule starts the tunnel on the last session's config, from memory or
// disk, on its own goroutine. A decision arriving meanwhile finds the flag and
// backs off.
func (m *Manager) raiseByRule(current netid.Network) bool {
	m.mutex.Lock()
	raw := m.config
	if len(raw) == 0 {
		stored, err := m.lastSession.Read()
		if err != nil {
			m.mutex.Unlock()
			logging.Printf("network rules: %v is not trusted and the remembered tunnel could not be read: %v", current, err)
			m.oweUnreadSession(nil)
			return false
		}
		m.sessionRereads.Store(0)
		raw = stored
		m.config = raw
	}
	if len(raw) == 0 || m.raisingByRule || m.atPortalLocked() {
		m.mutex.Unlock()
		if len(raw) == 0 {
			logging.Printf("network rules: %v is not trusted and there is no tunnel to raise", current)
		}
		return false
	}
	m.raisingByRule = true
	token := m.intent
	m.mutex.Unlock()

	logging.Printf("network rules: %v is not trusted, raising the tunnel", current)
	go func() {
		defer logging.Recover("raising the tunnel over a network rule")
		defer func() {
			m.mutex.Lock()
			m.raisingByRule = false
			m.mutex.Unlock()
		}()
		if err := m.startUnattended(raw, originRule, token); err != nil {
			logging.Printf("network rules: the tunnel did not come up: %v", err)
			m.startCameToNothing()
			// The rules owe the raise by themselves, only a pass to decide it is owed.
			m.oweAgain(&owedStart{}, token, err, "the network rule")
			m.emitState()
		}
	}()
	return true
}

// tunnelToRules is the tunnel as the rules decide on it: a start on its way and the return past a sign-in page count as
// coming up.
func (m *Manager) tunnelToRules() netrules.Tunnel {
	if m.tunnelRunning() {
		return netrules.TunnelUp
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.starting || m.releasing != nil || m.raisingByRule || m.restarting ||
		m.portalReturning != 0 || m.atPortalLocked() || (m.downForPortal && m.rules.Rules().Trusts(m.network)) {
		return netrules.TunnelComing
	}
	return netrules.TunnelDown
}

// settleNetwork reads the network for a whole pass and answers whether the machine moved since the last one.
// A reading made between two passes, as new rules make, takes no move from the next.
func (m *Manager) settleNetwork() bool {
	m.refreshNetwork()
	m.mutex.Lock()
	defer m.mutex.Unlock()
	moved := m.settled != m.network.Fingerprint
	m.settled = m.network.Fingerprint
	if m.settled.Known() {
		m.cameBack = moved && m.settled == m.stood
		m.stood = m.settled
	}
	return moved
}

// refreshNetwork reads where the machine stands, skipping the tunnel's own
// interface, and answers whether the reading moved. A name alone is no move: Windows
// sometimes reads a Wi-Fi network without its SSID.
func (m *Manager) refreshNetwork() bool {
	network := m.readNetwork(m.ownAdapter())

	m.mutex.Lock()
	previous := m.network
	m.network = network
	m.mutex.Unlock()
	switch {
	case previous.Fingerprint != network.Fingerprint:
		m.invisibility.StandIn(subnetOf(network))
		return true
	case previous.Name != network.Name || previous.GatewayMAC != network.GatewayMAC:
		m.emitState()
	}
	return false
}
