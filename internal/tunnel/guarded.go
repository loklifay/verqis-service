package tunnel

// guardLocked notes that the session up carries, unless a stop has already superseded it.
// The soft mode stays closed after such a session until [Manager.letGo] or a stop, whatever fails.
func (m *Manager) guardLocked() {
	if !m.supersededLocked(m.originToken) {
		m.guarded = true
	}
}

// letGo opens the network on a decision to be without the tunnel.
func (m *Manager) letGo() {
	m.mutex.Lock()
	m.guarded = false
	m.mutex.Unlock()
	m.killSwitch.ReleaseHold()
}

// startCameToNothing ends what a failed start held, except for a session that carried before it.
func (m *Manager) startCameToNothing() {
	m.mutex.Lock()
	guarded := m.guarded
	m.mutex.Unlock()
	if guarded {
		m.killSwitch.ReleaseSwitch()
		return
	}
	m.killSwitch.ReleaseHold()
}

// takeDownBroken takes down [session] over a failure its engine does not know of, and raises it again if it carried.
func (m *Manager) takeDownBroken(session int, failure error) {
	raised := m.raiseBroken(session, failure)
	m.mutex.Lock()
	if !raised && m.sessions == session && m.origin == originRestart {
		m.origin = originAsked
	}
	m.mutex.Unlock()
	m.stopSession(session)
	if !raised && m.sessionCurrent(session) {
		m.startCameToNothing()
	}
}

// raiseBroken raises [session] again, at once or when the pacing allows, and answers whether anything will.
// A start that never carried is left to whoever asked for it.
func (m *Manager) raiseBroken(session int, failure error) bool {
	m.mutex.Lock()
	token := m.originToken
	wanted := m.sessions == session && !m.supersededLocked(token) && ReconnectOnNetworkChange(m.config) &&
		(m.origin == originRestart || m.history.carried(session))
	m.mutex.Unlock()
	if !wanted || !retriable(failure) {
		return false
	}
	wait, taken := m.raiseAgain(owedStart{owed: true, token: token}, nil, nil, "the session broke", true)
	return taken || m.oweAfter(&m.restartOwed, token, wait, "a restart")
}
