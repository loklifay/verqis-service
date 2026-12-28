package tunnel

import (
	"slices"

	"verqis-service/internal/logging"
)

// ForgetServers drops the session kept to raise a tunnel without the client,
// with the pause, the starts owed to it and the network held for them, when it leads into one of
// [serverIDs] or back to one. A session up, starting or held keeps it.
func (m *Manager) ForgetServers(serverIDs []string) error {
	m.policy.Lock()
	m.mutex.Lock()
	raw := m.config
	if len(raw) == 0 {
		stored, err := m.lastSession.Read()
		if err != nil {
			m.mutex.Unlock()
			m.policy.Unlock()
			return err
		}
		raw = stored
	}
	if m.starting || m.held != nil || m.releasing != nil || carrying(m.active) || !leadsToAny(raw, serverIDs) {
		m.mutex.Unlock()
		m.policy.Unlock()
		return nil
	}
	m.dropConfigLocked()
	m.supersedeLocked()
	m.guarded = false
	decision := m.decideSessionLocked()
	decision.keep = false
	m.mutex.Unlock()
	m.endPause("its server was deleted")
	m.killSwitch.ReleaseRestart()
	m.policy.Unlock()

	logging.Printf("session: the remembered tunnel led to a deleted server and is forgotten")
	m.writeSession(decision)
	m.emitState()
	return nil
}

// leadsToAny tells whether [raw] raises one of [serverIDs] or returns to one.
func leadsToAny(raw []byte, serverIDs []string) bool {
	identity := sessionIdentityOf(raw)
	return slices.ContainsFunc(serverIDs, func(id string) bool {
		return id != "" && (id == identity.ServerID || id == identity.Base.ServerID)
	})
}
