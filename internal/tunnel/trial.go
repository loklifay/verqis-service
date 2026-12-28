package tunnel

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
)

// killSwitchTrialLasts is how long a trial waits to be confirmed.
const killSwitchTrialLasts = 90 * time.Second

// ErrTrialRefused is a kill switch trial with a mode, a port session or another trial in its way.
var ErrTrialRefused = errors.New("the kill switch cannot be tried now")

// killSwitchTrial is the strict mode on probation: back to off when its time runs out.
// Nothing is written down, so a restarted service finds the mode off.
type killSwitchTrial struct {
	pause

	// allowedDNS are the resolvers the off mode returns to, under [Manager.policy].
	allowedDNS []string
}

// TryKillSwitch blocks as the strict mode does until it is chosen, called off or out of time.
func (m *Manager) TryKillSwitch(allowedDNS []string, chosen []string) error {
	m.choosingKillSwitch.Lock()
	defer m.choosingKillSwitch.Unlock()
	if m.killSwitchUnread {
		return fmt.Errorf("%w: the stored mode is not read yet", ErrTrialRefused)
	}
	if err := m.beginTrial(allowedDNS, chosen); err != nil {
		return err
	}
	m.emitState()
	return nil
}

func (m *Manager) beginTrial(allowedDNS []string, chosen []string) error {
	m.policy.Lock()
	defer m.policy.Unlock()
	if m.killSwitch.State() != killswitch.StateOff || m.lifted.held() {
		return fmt.Errorf("%w: a mode is chosen already", ErrTrialRefused)
	}
	m.mutex.Lock()
	proxied := m.active == backend(m.proxy)
	m.mutex.Unlock()
	if proxied {
		return fmt.Errorf("%w: the session is a port", ErrTrialRefused)
	}
	m.decisions++
	_, before := m.killSwitch.Choice()
	m.trial.allowedDNS = before
	// Armed first, so no block stands without its end.
	m.trial.arm(time.Now().Add(killSwitchTrialLasts), m.trialRanOut)
	logging.Printf("kill switch: the strict mode is tried for %v", killSwitchTrialLasts)
	m.killSwitch.Try(allowedDNS, chosen)
	return nil
}

func (m *Manager) EndKillSwitchTrial() {
	m.policy.Lock()
	ended := m.endTrial("it was called off")
	m.policy.Unlock()
	if ended {
		m.emitState()
	}
}

func (m *Manager) trialRanOut(armed uint64) {
	m.policy.Lock()
	ended := m.trial.holds(armed) && m.endTrial("nobody confirmed it in time")
	m.policy.Unlock()
	if ended {
		m.emitState()
	}
}

// endTrial returns to the off mode, answering whether a trial ran. Called with policy held.
func (m *Manager) endTrial(because string) bool {
	if !m.trial.end() {
		return false
	}
	logging.Printf("kill switch: the trial is over, %s", because)
	m.decisions++
	m.killSwitch.EndTry(m.trial.allowedDNS)
	return true
}

// chooseOverTrial takes a mode chosen while a trial runs, answering whether the trial goes on.
// A window that comes back restates the off mode it has stored, which ends nothing.
// Called with policy held.
func (m *Manager) chooseOverTrial(mode killswitch.Mode, allowedDNS []string) bool {
	if !m.trial.holds(anyPause) {
		return false
	}
	if mode == killswitch.Off {
		m.trial.allowedDNS = slices.Clone(allowedDNS)
		return true
	}
	m.trial.end()
	logging.Printf("kill switch: the trial is over, the %s mode was chosen", mode)
	return false
}
