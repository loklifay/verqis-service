package tunnel

import (
	"bytes"
	"errors"
	"time"

	"verqis-service/internal/logging"
)

// heldStart is a start that found no network under the machine and waits for
// one: an adapter raised first only gets in the way of the network arriving.
type heldStart struct {
	raw    []byte
	origin startOrigin
	token  int
	// tries counts the releases that failed for now, for the wait before the next.
	tries int
	since time.Time
	// again is the try the pacing owes after such a failure, unset where only a network is waited for.
	again owedStart
}

// holdForNetwork keeps the start back when its config asks to wait and no
// adapter but a tunnel's carries a default route. A session already carrying
// is left to its own recovery.
func (m *Manager) holdForNetwork(terms startTerms, origin startOrigin, token int) bool {
	if !terms.waitsForNetwork || carrying(m.activeBackend()) ||
		m.networkPresent(m.ownAdapter()) {
		m.dropHeldStartOf(token)
		return false
	}

	m.mutex.Lock()
	if m.supersededLocked(token) {
		m.mutex.Unlock()
		return true
	}
	raw, revised := m.revisedLocked(terms.raw, token)
	m.held = &heldStart{raw: raw, origin: origin, token: token, since: time.Now()}
	m.config = raw
	m.returnWanted = terms.returns
	m.replaceReturnLocked(origin)
	if revised {
		m.returnWanted = ReconnectOnNetworkChange(raw)
	}
	// A pass that read a network since the read above found nothing to release.
	passed := m.network.Known()
	m.mutex.Unlock()
	m.rememberSession()
	logging.Printf("no network under the machine; the tunnel waits for one")
	m.emitState()
	if passed {
		go func() {
			defer logging.Recover("looking again for a network the held start missed")
			m.networkSettled()
		}()
	}
	return true
}

// releaseHeldStart raises the start that waited, once a network is there.
func (m *Manager) releaseHeldStart() bool {
	network := m.CurrentNetwork()
	if !network.Known() {
		m.leaveHeldToTheNetwork()
		return false
	}
	m.mutex.Lock()
	held := m.held
	m.held = nil
	if held != nil {
		m.releasing, m.released = held, held
	}
	m.mutex.Unlock()
	if held == nil {
		return false
	}

	logging.Printf("%v arrived; raising the tunnel that waited for a network", network)
	go func() {
		defer logging.Recover("raising the tunnel that waited for a network")
		err := errReleaseRevised
		for errors.Is(err, errReleaseRevised) {
			raw, ok := m.releasedConfig(held)
			if !ok {
				err = nil
				break
			}
			err = m.startUnattended(raw, held.origin, held.token)
		}
		if err != nil {
			logging.Printf("the tunnel that waited for a network did not come up: %v", err)
		}
		m.releaseEnded(held, err)
		if err != nil {
			m.emitState()
		}
	}()
	return true
}

// leaveHeldToTheNetwork forgets the timed try of a held start whose network went away.
func (m *Manager) leaveHeldToTheNetwork() {
	m.mutex.Lock()
	timed := m.held != nil && m.held.again.owed
	if timed {
		held := *m.held
		held.again = owedStart{}
		m.held = &held
	}
	m.mutex.Unlock()
	if timed {
		m.emitState()
	}
}

// releaseEnded settles a released start and puts back one that failed for something a later
// try may not meet, such as a resolver not answering yet. A stop meanwhile drops it.
func (m *Manager) releaseEnded(released *heldStart, err error) {
	m.mutex.Lock()
	if m.releasing == released {
		m.releasing = nil
	}
	if m.released == released {
		m.released = nil
	}
	if err == nil {
		m.mutex.Unlock()
		return
	}
	if !retriable(err) {
		m.mutex.Unlock()
		m.startCameToNothing()
		return
	}
	if m.supersededLocked(released.token) || m.held != nil || m.releasing != nil {
		m.mutex.Unlock()
		return
	}
	again := *released
	again.tries++
	wait := doubled(restartCooldown, released.tries, restartCeiling)
	watch := m.watch
	if watch != nil {
		again.again = owedStart{owed: true, token: released.token, due: time.Now().Add(wait), wait: wait}
	}
	m.held = &again
	m.mutex.Unlock()
	if watch == nil {
		logging.Printf("the tunnel waits again for the network to change")
		return
	}
	logging.Printf("raising the tunnel that waited for a network again in %v", wait)
	watch.scheduleAfter(wait, m.networkSettled)
}

// errReleaseRevised refuses the claim of a released start whose config was
// changed since its release. The release raises the changed one.
var errReleaseRevised = errors.New("the config changed while the released start was on its way")

// releasedConfig is what [held] raises now, false once it is no longer the
// release in flight.
func (m *Manager) releasedConfig(held *heldStart) ([]byte, bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.releasing != held {
		return nil, false
	}
	return held.raw, true
}

// revisedLocked is the config a start decided under [token] carries: the
// released start's own, which a change since the release may have moved past
// [raw].
func (m *Manager) revisedLocked(raw []byte, token int) ([]byte, bool) {
	if m.releasing == nil || m.releasing.token != token || bytes.Equal(m.releasing.raw, raw) {
		return raw, false
	}
	return m.releasing.raw, true
}

// reviseWaitingLocked carries a change of the session's config from [from] to
// [to] onto a start that waits for a network or is on its way after one.
func (m *Manager) reviseWaitingLocked(from, to []byte) {
	if m.held != nil && bytes.Equal(m.held.raw, from) {
		held := *m.held
		held.raw = to
		m.held = &held
	}
	if m.releasing != nil && bytes.Equal(m.releasing.raw, from) {
		m.releasing.raw = to
	}
}

// dropHeldStartOf drops the held start a start decided under [token] replaces.
// A start a stop has superseded replaces nothing.
func (m *Manager) dropHeldStartOf(token int) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if !m.supersededLocked(token) {
		m.held = nil
	}
}

func (m *Manager) holding() bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.held != nil
}
