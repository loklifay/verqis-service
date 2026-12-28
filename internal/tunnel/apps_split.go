package tunnel

import (
	"errors"
	"fmt"
	"time"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/splittunnel"
)

// noteSplitTunnel clears the application policy when the tunnel goes down.
// [Manager.noteAdapter] sets it once the adapter exists.
func (m *Manager) noteSplitTunnel(_ backend, state State) {
	if state == StateDisconnected {
		m.stopAppSplitWatch()
		m.appSplitting.Lock()
		defer m.appSplitting.Unlock()
		m.tunnelGate.Release()
		m.splitTunnel.Clear()
	}
}

// appSplitEvery paces the poll: a driver reset from outside drops the policy silently.
const appSplitEvery = 10 * time.Second

var errAppSplitLost = errors.New("the driver lost the policy again after it was put back")

// appSplitWatch is keyed by the session as well as the backend, since the next
// session of the same engine has the same backend.
type appSplitWatch struct {
	source  backend
	session int
	stop    chan struct{}
}

// watchAppSplit puts a lost policy back once and takes the tunnel down when it
// is lost again. A watch of the same session is kept.
func (m *Manager) watchAppSplit(source backend, session int) {
	m.mutex.Lock()
	if m.appSplitWatch != nil && m.appSplitWatch.source == source && m.appSplitWatch.session == session {
		m.mutex.Unlock()
		return
	}
	if m.appSplitWatch != nil {
		close(m.appSplitWatch.stop)
	}
	watch := &appSplitWatch{source: source, session: session, stop: make(chan struct{})}
	m.appSplitWatch = watch
	m.mutex.Unlock()

	go func() {
		defer logging.Recover("watching the split tunnel policy")
		ticker := time.NewTicker(appSplitEvery)
		defer ticker.Stop()
		putBack := false
		for {
			select {
			case <-watch.stop:
				return
			case <-ticker.C:
			}
			if !m.watching(watch) || !m.splitTunnel.Lost() {
				continue
			}
			if putBack {
				m.failSplitTunnel(errAppSplitLost, session)
				return
			}
			putBack = true
			logging.Printf("split tunnel: the driver lost the policy under the session, putting it back")
			if err := m.applyAppSplit(source, session); err != nil {
				m.failSplitTunnel(err, session)
				return
			}
		}
	}()
}

func (m *Manager) watching(watch *appSplitWatch) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.appSplitWatch == watch
}

func (m *Manager) stopAppSplitWatch() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.appSplitWatch != nil {
		close(m.appSplitWatch.stop)
		m.appSplitWatch = nil
	}
}

// killSwitchStateOf adds the session's split by application to what the backend
// knows: an including list narrows the filters to the user's own programs, and
// either list puts a machine-wide set beside the driver.
func (m *Manager) killSwitchStateOf(source backend) killswitch.TunnelState {
	state := source.killSwitchState()
	state.Joining = m.joiningAdapterLUID(source)
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()

	split := AppSplitFrom(raw)
	if !split.Wanted() {
		return state
	}
	state.Apps.Driver = true
	if split.Mode == "include" {
		state.Apps.Chosen = split.Paths
	}
	return state
}

// applyAppSplit does nothing for a session no longer current: its config is
// gone, and the policy standing is the next session's.
func (m *Manager) applyAppSplit(source backend, session int) error {
	m.appSplitting.Lock()
	defer m.appSplitting.Unlock()
	m.mutex.Lock()
	current := m.active == source && m.sessions == session
	raw := m.config
	m.mutex.Unlock()
	if !current {
		return nil
	}

	split := AppSplitFrom(raw).keeping(m.ownPrograms)
	if !split.Wanted() {
		m.stopAppSplitWatch()
		m.tunnelGate.Release()
		m.splitTunnel.Clear()
		return nil
	}

	luid := source.adapterLUID()
	// No adapter yet is not a driver failure: [Manager.noteAdapter] applies the policy later.
	if luid == 0 {
		return nil
	}
	if err := m.putSplit(splittunnel.Plan{
		Mode:       splittunnel.ParseMode(split.Mode),
		Paths:      split.Paths,
		TunnelLUID: luid,
	}); err != nil {
		return err
	}
	m.watchAppSplit(source, session)
	return m.applyTunnelGate(source, split, luid)
}

func (m *Manager) splitByNetwork(source backend) {
	session, ok := m.sessionOf(source)
	if !ok {
		return
	}
	if err := m.applyAppSplit(source, session); err != nil {
		m.failSplitTunnel(err, session)
	}
}

// applyTunnelGate closes the tunnel to programs outside an including list when
// the strict toggle asks for it. The destinations rules route there stay open.
func (m *Manager) applyTunnelGate(source backend, split AppSplit, luid uint64) error {
	if split.Mode != "include" || !split.Strict {
		m.tunnelGate.Release()
		return nil
	}
	return m.tunnelGate.Start(luid, source.ruleDestinations())
}

// failSplitTunnel takes the tunnel down, as the original does, so a chosen
// application never goes the wrong way unnoticed.
func (m *Manager) failSplitTunnel(err error, session int) {
	if !m.sessionCurrent(session) {
		logging.Printf("split tunnel: %v, of a session already gone", err)
		return
	}
	logging.Printf("split tunnel: %v", err)
	failure := fmt.Errorf("%w: %w", ErrSplitTunnel, err)
	m.sessionEnds(session, EndFailed, failure)
	if m.OnError != nil {
		m.OnError(failure)
	}
	go func() {
		defer logging.Recover("stopping the tunnel after a split tunnel failure")
		// Not Stop: the rules must not read this as a refusal in this network.
		m.takeDownBroken(session, failure)
	}()
}

func (m *Manager) sessionCurrent(session int) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.sessions == session
}
