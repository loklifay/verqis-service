package tunnel

import (
	"sync"

	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
)

// discoveryRetry paces the tries of a discovery set the filters refused. One
// waits at a time, the last refused, as an earlier one was for a departed adapter.
type discoveryRetry struct {
	mutex   sync.Mutex
	pending func()
	retry.Paced
}

func (r *discoveryRetry) later(again func()) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.pending = again
	r.After(firstRouteRetry, lastRouteRetry, func() {
		r.mutex.Lock()
		r.Started()
		pending := r.pending
		r.pending = nil
		r.mutex.Unlock()
		pending()
	})
}

func (r *discoveryRetry) settle() {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.Settled()
}

// guardDiscoveryBeside runs [Manager.guardDiscovery] in the background: on a new adapter Windows takes most
// of a second over the set.
func (m *Manager) guardDiscoveryBeside(source backend, luid uint64) {
	go func() {
		defer logging.Recover("keeping discovery off the tunnel")
		m.discoveryTurn.Lock()
		defer m.discoveryTurn.Unlock()
		if m.carriesOn(source, luid) {
			m.guardDiscovery(source, luid)
		}
	}()
}

// releaseDiscovery waits for a set on its way in, so it cannot outlive the session.
func (m *Manager) releaseDiscovery() {
	m.discoveryTurn.Lock()
	defer m.discoveryTurn.Unlock()
	m.discovery.Release()
}

func (m *Manager) carriesOn(source backend, luid uint64) bool {
	return m.current(source) && carrying(source) && source.adapterLUID() == luid
}

// guardDiscovery keeps discovery off the adapter [luid] of [source], and tries
// again after a refusal for as long as that adapter carries the session, as no
// network event may come to bring the set back.
func (m *Manager) guardDiscovery(source backend, luid uint64) {
	err := m.startDiscovery(luid)
	if err == nil {
		m.discoveryRetry.settle()
		return
	}
	logging.Printf("discovery: the groups stay open on the tunnel for now: %v", err)
	m.discoveryRetry.later(func() {
		defer logging.Recover("keeping discovery off the tunnel again")
		m.discoveryTurn.Lock()
		defer m.discoveryTurn.Unlock()
		if !m.carriesOn(source, luid) {
			m.discoveryRetry.settle()
			return
		}
		m.guardDiscovery(source, luid)
	})
}
