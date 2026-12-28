package tunnel

import (
	"time"

	"verqis-service/internal/logging"
)

// reachabilityEvery: NLM changes its mind on probes of its own, which the network
// watch never hears.
const reachabilityEvery = 5 * time.Second

type reachabilityWatch struct {
	stop chan struct{}
	done chan struct{}
}

func (m *Manager) startReachabilityWatch() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.reachabilityWatch != nil {
		return
	}
	watch := &reachabilityWatch{stop: make(chan struct{}), done: make(chan struct{})}
	m.reachabilityWatch = watch
	go func() {
		defer close(watch.done)
		defer logging.Recover("asking whether the network carries anything")
		ticker := time.NewTicker(reachabilityEvery)
		defer ticker.Stop()
		for {
			select {
			case <-watch.stop:
				return
			case <-ticker.C:
				m.checkReachability()
			}
		}
	}()
}

func (m *Manager) stopReachabilityWatch() {
	m.mutex.Lock()
	watch := m.reachabilityWatch
	m.reachabilityWatch = nil
	m.mutex.Unlock()
	if watch != nil {
		close(watch.stop)
		<-watch.done
	}
}

// checkReachability re-sends the state under a tunnel when the network's answer
// changed.
func (m *Manager) checkReachability() {
	m.mutex.Lock()
	down := m.downForPortal
	m.mutex.Unlock()
	if !m.tunnelRunning() && !down {
		return
	}
	asked := m.askingAboutPortal()
	answer := m.readReachability(m.ownAdapter())
	m.actOnPortal(answer, asked)
	m.mutex.Lock()
	changed := answer != m.reachability
	m.mutex.Unlock()
	if changed {
		m.emitState()
	}
}
