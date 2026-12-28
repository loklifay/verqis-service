package tunnel

import "time"

// SessionEnd is why a session went down, in the words the diagnostics carry.
type SessionEnd string

const (
	EndStopped   SessionEnd = "stopped"
	EndSwitched  SessionEnd = "switched"
	EndLowered   SessionEnd = "lowered"
	EndPaused    SessionEnd = "paused"
	EndRule      SessionEnd = "rule"
	EndPortal    SessionEnd = "portal"
	EndRestarted SessionEnd = "restarted"
	EndMoved     SessionEnd = "moved"
	EndFailed    SessionEnd = "failed"
	EndShutdown  SessionEnd = "shutdown"

	// EndDropped is a session that went down with nobody having said why.
	EndDropped SessionEnd = "dropped"
)

const sessionsKept = 10

// SessionRecord is one session of the history. It names the server only by
// the client's own id and carries no address, name or key, so it is kept
// whether or not the log is.
type SessionRecord struct {
	ServerID  string
	Container string
	Protocol  string

	Started time.Time

	// Lasted runs to now for a session still up.
	Lasted time.Duration

	Connected bool

	ReceivedBytes uint64
	SentBytes     uint64

	// Reached is how far the session came and when, measured from Started.
	Reached SessionReached

	// End is empty while the session runs, Failure is set only for EndFailed.
	End     SessionEnd
	Failure error
}

type SessionStep int

const (
	// ReachedNetwork is the network a start waited for. One that did not wait has none.
	ReachedNetwork SessionStep = iota

	// ReachedServer is the server's address known, its name resolved where it had one.
	ReachedServer

	ReachedInterface

	// ReachedAnswer is the first bytes from the server, read once a second.
	ReachedAnswer

	sessionSteps
)

var sessionStepWords = [sessionSteps]string{"network", "resolved", "interface", "answered"}

func (s SessionStep) String() string { return sessionStepWords[s] }

// SessionReached is when each step was first reached, zero for one nobody saw.
type SessionReached [sessionSteps]time.Duration

// sessionHistory is the last [sessionsKept] sessions, oldest first, held in
// memory only. The manager keeps it under its mutex.
type sessionHistory struct {
	entries []historyEntry
}

type historyEntry struct {
	session int
	record  SessionRecord
	open    bool
	ended   time.Time

	// why is the first reason given before the session ended.
	why     SessionEnd
	failure error
}

// begin opens [session], closing one still open at [at].
func (h *sessionHistory) begin(session int, identity SessionIdentity, at time.Time) {
	if last := h.last(); last != nil && last.open {
		h.close(last.session, at)
	}
	h.entries = append(h.entries, historyEntry{
		session: session,
		open:    true,
		record: SessionRecord{
			ServerID:  identity.ServerID,
			Container: identity.Container,
			Protocol:  identity.Protocol,
			Started:   at,
		},
	})
	if extra := len(h.entries) - sessionsKept; extra > 0 {
		h.entries = append(h.entries[:0:0], h.entries[extra:]...)
	}
}

// reached keeps the first time [session] came to [step].
func (h *sessionHistory) reached(session int, step SessionStep, at time.Time) {
	entry := h.find(session)
	if entry == nil || !entry.open || entry.record.Reached[step] != 0 {
		return
	}
	entry.record.Reached[step] = max(at.Sub(entry.record.Started), time.Nanosecond)
}

// waited moves the start of [session] back to [since], when it was asked for and found no network.
func (h *sessionHistory) waited(session int, since time.Time) {
	entry := h.find(session)
	if entry == nil || !entry.open {
		return
	}
	began := entry.record.Started
	entry.record.Started = since
	h.reached(session, ReachedNetwork, began)
}

// cause says that [session] is going down for [end]. A failure reported after
// the session already went down still names why it did, nothing else does.
func (h *sessionHistory) cause(session int, end SessionEnd, failure error) {
	entry := h.find(session)
	if entry == nil {
		return
	}
	if entry.open {
		if entry.why == "" {
			entry.why, entry.failure = end, failure
		}
		return
	}
	if end == EndFailed && entry.record.End == EndDropped {
		entry.record.End, entry.record.Failure = end, failure
	}
}

func (h *sessionHistory) connected(session int) {
	if entry := h.find(session); entry != nil && entry.open {
		entry.record.Connected = true
	}
}

// carried answers whether [session] was ever connected.
func (h *sessionHistory) carried(session int) bool {
	entry := h.find(session)
	return entry != nil && entry.record.Connected
}

func (h *sessionHistory) counted(session int, received, sent uint64) {
	if entry := h.find(session); entry != nil && entry.open {
		entry.record.ReceivedBytes, entry.record.SentBytes = received, sent
	}
}

func (h *sessionHistory) close(session int, at time.Time) {
	entry := h.find(session)
	if entry == nil || !entry.open {
		return
	}
	entry.open, entry.ended = false, at
	entry.record.End, entry.record.Failure = entry.why, entry.failure
	if entry.record.End == "" {
		entry.record.End = EndDropped
	}
}

// list copies the records, oldest first, with the open one measured to [now].
func (h *sessionHistory) list(now time.Time) []SessionRecord {
	records := make([]SessionRecord, 0, len(h.entries))
	for _, entry := range h.entries {
		record := entry.record
		if entry.open {
			record.Lasted = now.Sub(record.Started)
		} else {
			record.Lasted = entry.ended.Sub(record.Started)
		}
		records = append(records, record)
	}
	return records
}

func (h *sessionHistory) last() *historyEntry {
	if len(h.entries) == 0 {
		return nil
	}
	return &h.entries[len(h.entries)-1]
}

func (h *sessionHistory) find(session int) *historyEntry {
	for index := len(h.entries) - 1; index >= 0; index-- {
		if h.entries[index].session == session {
			return &h.entries[index]
		}
	}
	return nil
}

func (h *sessionHistory) noted(session int, state State, at time.Time) {
	switch state {
	case StateConnected:
		h.connected(session)
	case StateDisconnected:
		h.close(session, at)
	}
}

// sessionEnds says why [session] is about to be taken down.
func (m *Manager) sessionEnds(session int, end SessionEnd, failure error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.history.cause(session, end, failure)
}

func (m *Manager) currentSessionEnds(end SessionEnd) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.history.cause(m.sessions, end, nil)
}

// startRefused closes [session], whose engine did not come up. A stop that came
// first is the reason.
func (m *Manager) startRefused(session int, err error, stopped bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if !stopped {
		m.history.cause(session, EndFailed, err)
	}
	m.history.close(session, time.Now())
}

// sessionReached notes that the session [source] holds came to [step].
func (m *Manager) sessionReached(source backend, step SessionStep) {
	at := time.Now()
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.active == source {
		m.history.reached(m.sessions, step, at)
	}
}
