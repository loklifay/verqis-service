package tunnel

import (
	"bytes"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"verqis-service/internal/logging"
)

// familyOf groups the protocols one engine carries.
func familyOf(protocol string) string {
	switch protocol {
	case protocolAwg, protocolWireGuard:
		return protocolWireGuard
	case protocolXray, protocolSSXray:
		return protocolXray
	default:
		return ""
	}
}

func crossesEngines(running, next map[string]any) bool {
	was, is := familyOf(field(running, "protocol")), familyOf(field(next, "protocol"))
	return was != "" && is != "" && was != is
}

// familyChangeBetween answers whether [next] carries the running session onto a
// server of the other engine (AmneziaWG or WireGuard and XRay, either way) with
// everything around the server unchanged.
func familyChangeBetween(running, next map[string]any) bool {
	if !crossesEngines(running, next) ||
		proxySessionOf(running).Wanted() || proxySessionOf(next).Wanted() {
		return false
	}
	ofServer := func(key string) bool { return key == "protocol" || strings.HasSuffix(key, "_config_data") }
	change, ok := liveChangeBetween(
		withoutKeys(inCommonForm(running), ofServer), withoutKeys(inCommonForm(next), ofServer))
	return ok && !change.apps && !change.rules && !change.sites && !change.blockedApps
}

// inCommonForm makes comparable what the client writes for one engine alone: the IPv6 mode, and an excluding list that
// names nothing beyond the bypassed local network.
func inCommonForm(document map[string]any) map[string]any {
	common := maps.Clone(document)
	// Carrying and blocking differ by the server, only leaving past the tunnel is a choice.
	delete(common, "ipv6Mode")
	if mode := sessionIPv6Of(document, field(document, "protocol")); mode == "bypass" {
		common["ipv6Mode"] = mode
	}
	var local []netip.Prefix
	if boolField(document, "bypassLocalNetwork") {
		local = prefixList(document["localNetworks"])
	}
	listed := splitMode(document) == splitInclude ||
		splitMode(document) == splitExclude && slices.ContainsFunc(prefixList(document["splitTunnelSites"]),
			func(site netip.Prefix) bool { return !slices.Contains(local, site) })
	if !listed {
		delete(common, "splitTunnelType")
		delete(common, "splitTunnelSites")
	}
	return common
}

// joining is the other engine's session raised beside the active one to take
// it over, and what it has said so far.
type joining struct {
	source  backend
	settled chan error

	// said is the last state it told, only a connected session is handed over.
	said State

	// bypass are the ways past the tunnel its adapter came up with.
	bypass []netip.Prefix
}

func (j *joining) settle(err error) {
	select {
	case j.settled <- err:
	default:
	}
}

// familyJoinTimeout fits inside the client's deadline for a live change.
const familyJoinTimeout = 20 * time.Second

var errJoinTimedOut = errors.New("the other engine did not connect in time")

// carriedSession is what the sessions a change of engine handed over counted:
// the session's totals and clock go on from there.
type carriedSession struct {
	sent, received                 uint64
	selectorSent, selectorReceived uint64
	started                        time.Time
}

func (c *carriedSession) add(last Statistics) {
	c.sent += last.SentBytes
	c.received += last.ReceivedBytes
	c.selectorSent += last.SelectorSentBytes
	c.selectorReceived += last.SelectorReceivedBytes
}

// takeFamily raises [raw] on the other engine beside the [active] session and
// hands the session over once the new one connects, else the running session
// stays. A stop since [token] supersedes every step.
func (m *Manager) takeFamily(active backend, current []byte, sessions, token int, raw []byte) (bool, error) {
	protocol, err := ProtocolOf(raw)
	if err != nil {
		return false, nil
	}
	target, err := m.backendFor(protocol, ProxySessionFrom(raw))
	if err != nil || target == active || target == backend(m.proxy) ||
		target.Snapshot().State != StateDisconnected {
		return false, nil
	}
	luid := active.adapterLUID()
	if luid == 0 || !m.changeCurrent(active, sessions, token) {
		return false, nil
	}
	restore, err := active.admitBeside()
	if err != nil {
		logging.Printf("the session kept its own block, no other engine rises beside it: %v", err)
		return false, nil
	}
	joined := &joining{source: target, settled: make(chan error, 1)}
	// Registered under the stop's own check, so a stop finds it or has refused it.
	m.mutex.Lock()
	if m.active != active || m.sessions != sessions || m.supersededLocked(token) {
		m.mutex.Unlock()
		restore()
		return false, nil
	}
	m.joining = joined
	m.mutex.Unlock()

	target.raiseBeside(luid)
	err = target.Start(m.intentContext(token), raw)
	target.raiseBeside(0)
	if err == nil {
		err = joined.wait(familyJoinTimeout)
	}
	if err == nil {
		err = m.handOver(active, target, joined, current, sessions, token, raw)
	}
	if err != nil {
		logging.Printf("the other engine did not take the session over, it stays: %v", err)
		m.dropJoining(joined)
		restore()
		return false, nil
	}
	active.Stop()
	logging.Printf("the other engine took the session over")
	return true, nil
}

// changeCurrent answers whether a change decided under [token] over the
// [sessions] session of [active] may still go on.
func (m *Manager) changeCurrent(active backend, sessions, token int) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return m.active == active && m.sessions == sessions && !m.supersededLocked(token)
}

func (j *joining) wait(within time.Duration) error {
	timer := time.NewTimer(within)
	defer timer.Stop()
	select {
	case err := <-j.settled:
		return err
	case <-timer.C:
		return errJoinTimedOut
	}
}

// handOver makes [target] the session, unless anything moved the session the
// change was decided on: another change, a stop or another start.
func (m *Manager) handOver(
	active, target backend, joined *joining, current []byte, sessions, token int, raw []byte,
) error {
	was := active.Snapshot()
	m.mutex.Lock()
	if m.active != active || m.joining != joined || m.sessions != sessions ||
		m.supersededLocked(token) || !bytes.Equal(m.config, current) {
		m.mutex.Unlock()
		return errSuperseded
	}
	if joined.said != StateConnected {
		m.mutex.Unlock()
		return ErrStartFailed
	}
	m.carried.add(m.lastStatistics)
	if m.carried.started.IsZero() {
		m.carried.started = time.Now().Add(-was.ConnectedFor)
	}
	m.lastStatistics = Statistics{}
	m.active, m.config, m.joining = target, raw, nil
	m.silence.forget()
	bypass := joined.bypass
	m.mutex.Unlock()

	// The block of its own first, as the kill switch drops its filters once the session has them.
	target.standAlone()
	m.noteAdapter(target, bypass)
	m.rememberSession()
	m.KickDpi()
	return nil
}

// dropJoining takes down the session that did not take over, and the kill
// switch holds the running one's adapter alone again.
func (m *Manager) dropJoining(joined *joining) {
	m.mutex.Lock()
	if m.joining == joined {
		m.joining = nil
	}
	m.mutex.Unlock()
	joined.source.Stop()
	if active := m.activeBackend(); active != nil {
		m.killSwitch.TunnelUp(m.killSwitchStateOf(active))
	}
}

// joiningSaid is what the session raised beside says before it takes over:
// connected settles the handover, down ends it. It answers whether [source] is
// that session, which one already made current is not.
func (m *Manager) joiningSaid(source backend, state State) bool {
	m.mutex.Lock()
	joined := m.joining
	if joined == nil || joined.source != source {
		m.mutex.Unlock()
		return false
	}
	joined.said = state
	m.mutex.Unlock()
	switch state {
	case StateConnected:
		joined.settle(nil)
	case StateDisconnected:
		joined.settle(ErrStartFailed)
	}
	return true
}

// joiningAdapter permits the adapter of the session raised beside beside the
// running one's.
func (m *Manager) joiningAdapter(source backend, bypass []netip.Prefix) {
	joined := m.joiningOf(source)
	if joined == nil {
		return
	}
	m.mutex.Lock()
	joined.bypass = bypass
	m.mutex.Unlock()
	if active := m.activeBackend(); active != nil {
		m.killSwitch.TunnelUp(m.killSwitchStateOf(active))
	}
}

func (m *Manager) joiningOf(source backend) *joining {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.joining == nil || m.joining.source != source {
		return nil
	}
	return m.joining
}

// joiningAdapterLUID is the adapter of a session raised beside [source] to
// take it over, or zero.
func (m *Manager) joiningAdapterLUID(source backend) uint64 {
	m.mutex.Lock()
	joined := m.joining
	m.mutex.Unlock()
	if joined == nil || joined.source == source {
		return 0
	}
	return joined.source.adapterLUID()
}

// carry lays what the sessions handed over counted under [statistics], unless
// [source] stopped being the [sessions] session while the sample was read.
func (m *Manager) carry(source backend, sessions int, statistics Statistics) (Statistics, bool) {
	m.mutex.Lock()
	if m.active != source || m.sessions != sessions {
		m.mutex.Unlock()
		return Statistics{}, false
	}
	m.lastStatistics = statistics
	m.silence.heard(statistics)
	carried := m.carried
	statistics.SentBytes += carried.sent
	statistics.ReceivedBytes += carried.received
	statistics.SelectorSentBytes += carried.selectorSent
	statistics.SelectorReceivedBytes += carried.selectorReceived
	m.history.counted(m.sessions, statistics.ReceivedBytes, statistics.SentBytes)
	if statistics.ReceivedBytes > 0 || !statistics.LastHandshake.IsZero() {
		m.history.reached(m.sessions, ReachedAnswer, time.Now())
	}
	m.mutex.Unlock()
	return statistics, true
}
