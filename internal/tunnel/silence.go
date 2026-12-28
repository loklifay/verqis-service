package tunnel

import "time"

// steadyAnswers is how long a session raised again has to keep answering for the silence
// before it to be over: longer than a server answering in scraps takes to show.
const steadyAnswers = starvedWindow + answerGrace

// silenceAfterRestart is whether a session raised again for its silence has
// gone quiet once more: a server that is gone rather than a socket gone stale,
// and the client may hold another. Android's SilenceAfterReconnect.
type silenceAfterRestart struct {
	awaiting   bool
	unanswered bool
	answers    answerRun
}

func (s *silenceAfterRestart) restarted() { s.awaiting = true }

// noted answers whether the state changed what the client is told. An XRay
// session reads connected before anything came back, so only an answer after
// the silence clears it, never a first connected.
func (s *silenceAfterRestart) noted(state State) bool {
	if state != StateConnected {
		s.answers = answerRun{}
	}
	switch {
	case state == StateReconnecting && s.awaiting && !s.unanswered:
		s.unanswered = true
		return true
	case state == StateConnected && s.unanswered:
		*s = silenceAfterRestart{}
		return true
	}
	return false
}

// heard forgets the restart once the session has answered steadily since, so that a later
// silence is the first of its own.
func (s *silenceAfterRestart) heard(statistics Statistics) {
	if s.awaiting && !s.unanswered && s.answers.take(statistics) >= steadyAnswers {
		*s = silenceAfterRestart{}
	}
}

func (s *silenceAfterRestart) forget() { *s = silenceAfterRestart{} }

// answerRun is a run of answers with no gap past [handshakeGrace], which an idle WireGuard
// session keeps within by its handshakes alone.
type answerRun struct {
	read      bool
	received  uint64
	handshake time.Time

	first, last time.Time
}

// take is how long the run has lasted up to its newest answer. The first reading and counters
// that started over only show where they stand.
func (r *answerRun) take(statistics Statistics) time.Duration {
	answered := r.read &&
		(statistics.ReceivedBytes > r.received || statistics.LastHandshake.After(r.handshake))
	r.read = true
	r.received, r.handshake = statistics.ReceivedBytes, statistics.LastHandshake
	if answered {
		if r.first.IsZero() || statistics.Sampled.Sub(r.last) > handshakeGrace {
			r.first = statistics.Sampled
		}
		r.last = statistics.Sampled
	}
	return r.last.Sub(r.first)
}
