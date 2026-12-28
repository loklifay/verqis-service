package tunnel

import (
	"bytes"
	"encoding/json"
	"time"

	"verqis-service/internal/jsondoc"
	"verqis-service/internal/killswitch"
	"verqis-service/internal/logging"
	"verqis-service/internal/netid"
	"verqis-service/internal/netrules"
	"verqis-service/internal/netstate"
)

// serverSettle is what a new network waits beyond the settling delay before
// its server is raised.
const serverSettle = 6 * time.Second

// networkServers is what a config says about servers of networks: the choices,
// and the session the client raised, which every network without one returns to.
type networkServers struct {
	choices []netrules.ServerChoice
	rules   json.RawMessage
	base    json.RawMessage
	baseWay netrules.Way
}

// writtenServers is the part of a config [networkServers] is built from.
type writtenServers struct {
	Rules []struct {
		Transport netid.Transport    `json:"transport"`
		Network   *netid.Fingerprint `json:"network"`
		Container string             `json:"container,omitempty"`
		Config    json.RawMessage    `json:"config"`
	} `json:"networkServers"`
	Base *struct {
		ServerID string          `json:"sessionServerId"`
		Config   json.RawMessage `json:"config"`
	} `json:"networkBase"`
	ServerID  string `json:"sessionServerId"`
	Container string `json:"sessionContainer"`
}

func writtenServersOf(raw []byte) (writtenServers, bool) {
	var document writtenServers
	if err := json.Unmarshal(raw, &document); err != nil || (len(document.Rules) == 0 && document.Base == nil) {
		return writtenServers{}, false
	}
	return document, true
}

func networkServersOf(raw []byte) (networkServers, bool) {
	document, ok := writtenServersOf(raw)
	if !ok {
		return networkServers{}, false
	}
	servers := networkServers{
		baseWay: netrules.Way{ServerID: document.ServerID, Container: document.Container},
		base:    raw,
	}
	if document.Base != nil {
		servers.base = document.Base.Config
		base, _ := jsondoc.Decode(servers.base)
		servers.baseWay = netrules.Way{ServerID: document.Base.ServerID, Container: jsondoc.Field(base, "sessionContainer")}
	}
	// A base saved with its rules still in it is read as a session of its own.
	if bare, ok := withoutNetworkServers(servers.base); ok {
		servers.base = bare
	}
	for _, rule := range document.Rules {
		inner, ok := jsondoc.Decode(rule.Config)
		if !ok {
			continue
		}
		servers.choices = append(servers.choices, netrules.ServerChoice{
			Transport: rule.Transport,
			Network:   rule.Network,
			Way:       wayOf(inner),
			Named:     rule.Container != "",
			Config:    rule.Config,
		})
	}
	if len(document.Rules) > 0 {
		servers.rules, _ = json.Marshal(document.Rules)
	}
	return servers, true
}

func wayOf(document map[string]any) netrules.Way {
	return netrules.Way{
		ServerID:  jsondoc.Field(document, "sessionServerId"),
		Container: jsondoc.Field(document, "sessionContainer"),
	}
}

// passedWays are the containers of the session's server that did not answer on
// Network before the client raised the one it stands on.
type passedWays struct {
	Network    netid.Fingerprint `json:"network"`
	Containers []string          `json:"containers"`
}

// standingOf reads the session of [raw] for a judgement on [current].
func standingOf(raw []byte, current netid.Fingerprint) netrules.Standing {
	var document struct {
		ServerID  string     `json:"sessionServerId"`
		Container string     `json:"sessionContainer"`
		Moved     bool       `json:"networkMoved"`
		Passed    passedWays `json:"passedWays"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		logging.Printf("network servers: the session does not read: %v", err)
	}
	standing := netrules.Standing{
		Way:   netrules.Way{ServerID: document.ServerID, Container: document.Container},
		Moved: document.Moved,
	}
	if document.Passed.Network == current {
		standing.Passed = document.Passed.Containers
	}
	return standing
}

// forgetPassedWays drops what did not answer on a network the machine has left:
// back on it, the rule is tried again. It answers whether the config changed.
func (m *Manager) forgetPassedWays(raw []byte, current netid.Fingerprint) bool {
	document, ok := jsondoc.Decode(raw)
	if !ok || document["passedWays"] == nil {
		return false
	}
	var written struct {
		Passed passedWays `json:"passedWays"`
	}
	if err := json.Unmarshal(raw, &written); err == nil && written.Passed.Network == current {
		return false
	}
	delete(document, "passedWays")
	updated, err := json.Marshal(document)
	if err != nil {
		return false
	}
	m.reconfiguring.Lock()
	defer m.reconfiguring.Unlock()
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if !bytes.Equal(m.config, raw) {
		return true
	}
	m.config = updated
	m.reviseWaitingLocked(raw, updated)
	return true
}

// withoutNetworkServers is [config] as a session of its own, with no rules,
// no base and nothing about how it came up in it.
func withoutNetworkServers(config []byte) ([]byte, bool) {
	document, ok := jsondoc.Decode(config)
	if !ok {
		return nil, false
	}
	delete(document, "networkServers")
	delete(document, "networkBase")
	delete(document, "networkMoved")
	delete(document, "passedWays")
	bare, err := json.Marshal(document)
	return bare, err == nil
}

// carrying is [config] marked as raised by a rule, with the rules and the base
// put in, so the session can move again. With no rule left it goes alone.
func (s networkServers) carrying(config []byte) ([]byte, bool) {
	bare, ok := withoutNetworkServers(config)
	if !ok {
		return nil, false
	}
	document, ok := jsondoc.Decode(bare)
	if !ok {
		return nil, false
	}
	document["networkMoved"] = true
	if s.rules != nil {
		document["networkServers"] = s.rules
		document["networkBase"] = map[string]any{
			"sessionServerId": s.baseWay.ServerID,
			"config":          s.base,
		}
	}
	carried, err := json.Marshal(document)
	return carried, err == nil
}

// SetNetworkServers takes rules changed under a live session and judges the
// current network against them at once. It answers whether the session took them.
func (m *Manager) SetNetworkServers(entries json.RawMessage) bool {
	var rules []json.RawMessage
	if err := json.Unmarshal(entries, &rules); err != nil {
		logging.Printf("network servers: the rules are not a list: %v", err)
		return false
	}
	token := m.stopCount()
	if !m.tunnelRunning() {
		return false
	}
	// A live change in flight must not find the config moved under it.
	m.reconfiguring.Lock()
	published := m.publishNetworkServers(rules, token)
	m.reconfiguring.Unlock()
	if !published {
		return false
	}
	m.rememberSession()
	// A live move waits for the engine, the caller must not.
	go func() {
		defer logging.Recover("moving the session to the server of this network")
		m.switchServerHere()
	}()
	return true
}

// publishNetworkServers gives the rules to the session standing under [token]:
// one raised after a stop came with rules of its own.
func (m *Manager) publishNetworkServers(rules []json.RawMessage, token int) bool {
	for {
		m.mutex.Lock()
		raw, superseded := m.config, m.supersededLocked(token)
		m.mutex.Unlock()
		if superseded {
			return false
		}
		updated, ok := withNetworkServers(raw, rules)
		if !ok {
			return false
		}
		m.mutex.Lock()
		if !m.supersededLocked(token) && bytes.Equal(m.config, raw) {
			m.config = updated
			m.reviseWaitingLocked(raw, updated)
			m.mutex.Unlock()
			return true
		}
		m.mutex.Unlock()
		logging.Printf("network servers: the session changed while the rules were put in; asking again")
	}
}

// networkBaseOf names the way in a network's rule moved the session from, which
// a window changing the settings has to build afresh. Zero while it stands there.
func networkBaseOf(document map[string]any) netrules.Way {
	base, ok := document["networkBase"].(map[string]any)
	if !ok {
		return netrules.Way{}
	}
	config, _ := base["config"].(map[string]any)
	way := netrules.Way{
		ServerID:  jsondoc.Field(base, "sessionServerId"),
		Container: jsondoc.Field(config, "sessionContainer"),
	}
	if way.Same(wayOf(document)) {
		return netrules.Way{}
	}
	return way
}

// keptNetworkBase is [raw], read as [next], both given back the base [running] carries when
// they change the settings of the same way in, as a window that names no base cannot build it.
func keptNetworkBase(running, next map[string]any, raw []byte) []byte {
	// A base that is the way in itself is the old copy of what [raw] changes.
	if networkBaseOf(running) == (netrules.Way{}) {
		return raw
	}
	rules, _ := next["networkServers"].([]any)
	if next["networkBase"] != nil || len(rules) == 0 || !wayOf(next).Same(wayOf(running)) {
		return raw
	}
	next["networkBase"] = running["networkBase"]
	kept, err := json.Marshal(next)
	if err != nil {
		return raw
	}
	return kept
}

func withNetworkServers(raw []byte, rules []json.RawMessage) ([]byte, bool) {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return nil, false
	}
	_, hasBase := document["networkBase"].(map[string]any)
	switch {
	case len(rules) == 0 && !hasBase:
		delete(document, "networkServers")
	case hasBase:
		document["networkServers"] = rules
	default:
		bare, ok := withoutNetworkServers(raw)
		if !ok {
			return nil, false
		}
		document["networkServers"] = rules
		document["networkBase"] = map[string]any{
			"sessionServerId": jsondoc.Field(document, "sessionServerId"),
			"config":          json.RawMessage(bare),
		}
	}
	updated, err := json.Marshal(document)
	return updated, err == nil
}

// HoldNetworkRules records a hand on the tunnel: no rule acts on it until the
// machine stands on another network.
func (m *Manager) HoldNetworkRules() {
	m.rules.Hold(m.CurrentNetwork().Fingerprint)
	m.mutex.Lock()
	m.holds++
	m.mutex.Unlock()
	m.dropServerSwitch()
}

func (m *Manager) dropServerSwitch() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.dropServerSwitchLocked()
}

func (m *Manager) dropServerSwitchLocked() {
	if m.serverSwitch != nil {
		m.serverSwitch.Stop()
		m.serverSwitch = nil
	}
}

func (m *Manager) scheduleServerSwitch() {
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	if _, ok := writtenServersOf(raw); !ok {
		m.dropServerSwitch()
		return
	}
	m.switchServerAfter(serverSettle)
}

// judgeServerOf has a session the service raised itself judged against the network it stands on.
// A judgement already due keeps its time, and a start still held is judged once it is let out.
func (m *Manager) judgeServerOf(token int) {
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	if _, ok := writtenServersOf(raw); !ok {
		return
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.supersededLocked(token) || m.held != nil || m.serverSwitch != nil {
		return
	}
	m.switchServerAfterLocked(serverSettle)
}

func (m *Manager) switchServerAfter(wait time.Duration) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.switchServerAfterLocked(wait)
}

func (m *Manager) switchServerAfterLocked(wait time.Duration) {
	m.dropServerSwitchLocked()
	var due *time.Timer
	due = time.AfterFunc(wait, func() {
		defer logging.Recover("moving the session to the server of this network")
		m.mutex.Lock()
		dropped := m.serverSwitch != due
		if !dropped {
			m.serverSwitch = nil
		}
		m.mutex.Unlock()
		if !dropped {
			m.switchServerHere()
		}
	})
	m.serverSwitch = due
}

// switchServerHere moves the session to the server of the network it stands
// on. The config stays the one the engine runs until a move is taken, so the
// status never names a server the tunnel is not on.
func (m *Manager) switchServerHere() {
	for m.trySwitchServer() {
	}
}

// trySwitchServer answers whether the session left the config the move was
// worked out from, so it has to be judged again.
func (m *Manager) trySwitchServer() bool {
	if !m.tunnelRunning() || !m.paused.deadline().IsZero() {
		return false
	}
	m.mutex.Lock()
	holds := m.holds
	m.mutex.Unlock()
	current := m.CurrentNetwork()
	// No network names no server, and the one that comes is judged by its own pass.
	if !current.Known() {
		return false
	}
	m.mutex.Lock()
	raw := m.config
	m.mutex.Unlock()
	if m.forgetPassedWays(raw, current.Fingerprint) {
		m.rememberSession()
		return true
	}
	if m.rules.Held(current.Fingerprint) || m.rules.Rules().Trusts(current) {
		return false
	}
	servers, ok := networkServersOf(raw)
	if !ok {
		return false
	}
	base := netrules.ServerChoice{Way: servers.baseWay, Config: servers.base}
	target, moves := netrules.TargetFor(servers.choices, base, current.Fingerprint, standingOf(raw, current.Fingerprint))
	if !moves {
		return false
	}
	carried, ok := servers.carrying(target.Config)
	if !ok {
		logging.Printf("network servers: the config of the server of this network is not JSON")
		return false
	}
	logging.Printf("network servers: %v has a server of its own; moving the session to it", current)
	from := workedOut{config: raw, network: current.Fingerprint, onNetwork: true, holds: holds}
	// In place where the engine takes the other server, down and up otherwise.
	if answer, err := m.reconfigureFrom(&from, carried); answer.Applied {
		return false
	} else if err != nil {
		logging.Printf("network servers: the session did not take the server while up: %v", err)
	}
	wait, taken := m.restartInto(from, carried, "this network has a server of its own")
	if taken {
		return false
	}
	m.mutex.Lock()
	moved := !m.standsLocked(&from)
	m.mutex.Unlock()
	if moved {
		return true
	}
	logging.Printf("network servers: the move waits %v", wait)
	m.switchServerAfter(wait)
	return false
}

// portalAsked is what stood when the network was asked about a sign-in page.
type portalAsked struct {
	token   int
	session int
	network netid.Network
}

func (m *Manager) askingAboutPortal() portalAsked {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return portalAsked{token: m.intent, session: m.sessions, network: m.network}
}

func (m *Manager) stillAskedLocked(asked portalAsked) bool {
	return asked == portalAsked{token: m.intent, session: m.sessions, network: m.network}
}

// actOnPortal lowers the tunnel while the network holds a sign-in page and
// raises it once the network lets traffic through, unless a stop, a start or
// a move since [asked] superseded the answer. A kill switch outranks the page.
func (m *Manager) actOnPortal(answer netstate.State, asked portalAsked) {
	switch answer {
	case netstate.Portal:
		if !m.tunnelRunning() {
			return
		}
		// Under the policy lock, so a mode chosen since cannot slip in.
		m.policy.Lock()
		mode, _ := m.killSwitch.Choice()
		if mode == killswitch.Soft || mode == killswitch.Strict {
			m.policy.Unlock()
			return
		}
		m.mutex.Lock()
		if m.downForPortal || !m.stillAskedLocked(asked) {
			m.mutex.Unlock()
			m.policy.Unlock()
			return
		}
		m.waitAtPortalLocked()
		session := m.lowerLocked()
		m.mutex.Unlock()
		m.policy.Unlock()
		logging.Printf("the network holds a sign-in page; lowering the tunnel until it is passed")
		m.stopSession(session)
		m.emitState()
	case netstate.Validated:
		// The wait ends and the return is decided in one step.
		m.mutex.Lock()
		if !m.downForPortal || !m.stillAskedLocked(asked) {
			m.mutex.Unlock()
			return
		}
		raw, token, ticket := m.passPortalLocked()
		m.mutex.Unlock()
		logging.Printf("the sign-in page is passed; raising the tunnel again")
		go func() {
			defer logging.Recover("raising the tunnel after a sign-in page")
			m.returnPastPortal(raw, token, ticket, portalReturnRetry)
		}()
	}
}

func (m *Manager) passPortalLocked() (raw []byte, token, ticket int) {
	m.downForPortal = false
	m.portalReturn++
	m.portalReturning = m.portalReturn
	return m.config, m.intent, m.portalReturn
}

func (m *Manager) waitAtPortalLocked() {
	m.downForPortal, m.portalNetwork = true, m.network.Fingerprint
}

func (m *Manager) atPortalLocked() bool {
	return m.downForPortal && m.network.Fingerprint == m.portalNetwork
}

// portalReturnRetry is the first wait before a return past a sign-in page that
// failed for now is tried again. Each later one doubles up to restartCeiling.
const portalReturnRetry = 5 * time.Second

// returnPastPortal raises the session the sign-in page lowered and retries a
// failure that may pass, until a stop supersedes [token] or another start owns
// the tunnel. [ticket] is the [Manager.portalReturn] the decision took.
func (m *Manager) returnPastPortal(raw []byte, token, ticket int, wait time.Duration) {
	defer func() {
		m.mutex.Lock()
		defer m.mutex.Unlock()
		if m.portalReturning == ticket {
			m.portalReturning = 0
		}
	}()
	superseded := m.intentContext(token).Done()
	for attempt := 0; ; attempt++ {
		if !m.claimPortalReturn(token, ticket) {
			return
		}
		err := m.startUnattended(raw, originRule, token)
		m.mutex.Lock()
		if m.portalReturn == ticket {
			m.portalClaiming = false
		}
		m.mutex.Unlock()
		if err == nil {
			return
		}
		logging.Printf("the tunnel did not come back after the sign-in page: %v", err)
		m.emitState()
		if !retriable(err) {
			return
		}
		pause := doubled(wait, attempt, restartCeiling)
		logging.Printf("raising the tunnel past the sign-in page again in %v", pause)
		timer := time.NewTimer(pause)
		select {
		case <-superseded:
			timer.Stop()
			return
		case <-timer.C:
		}
		if m.portalOvertaken(ticket) || m.tunnelRunning() || !m.paused.deadline().IsZero() {
			return
		}
		if m.readReachability(m.ownAdapter()) != netstate.Validated {
			m.mutex.Lock()
			if !m.supersededLocked(token) && m.portalReturn == ticket {
				m.waitAtPortalLocked()
			}
			m.mutex.Unlock()
			m.emitState()
			return
		}
	}
}

func (m *Manager) portalOvertaken(ticket int) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.portalReturn != ticket
}

// claimPortalReturn answers whether the return numbered [ticket] may try, and
// marks it as about to claim.
func (m *Manager) claimPortalReturn(token, ticket int) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.portalReturn != ticket || m.supersededLocked(token) {
		return false
	}
	m.portalClaiming = true
	return true
}
