package tunnel

import (
	"time"

	"verqis-service/internal/route"
)

// answerGrace is how long traffic may go unanswered before the peer counts as
// gone. It is shorter than AmneziaWG's three minutes, as active writing is stronger evidence.
const answerGrace = 90 * time.Second

// liveness judges the peer by the counters, as a handshake does for WireGuard.
// An idle tunnel is left alone.
type liveness struct {
	sent     uint64
	received uint64
	seen     time.Time

	// owed is the earliest moment something unanswered was sent, zero if none.
	owed time.Time
}

// gone answers whether the peer has stopped answering. Only an answer clears
// what is owed: behind a dead tunnel applications retry with pauses, and a
// second with nothing sent says nothing about the peer.
func (l *liveness) gone(counters route.Counters, now time.Time) bool {
	// An ask made before an unwatched gap has no known age.
	first := l.seen.IsZero() || now.Sub(l.seen) > answerGrace
	answered := counters.ReceivedBytes != l.received
	asked := counters.SentBytes != l.sent
	previous := l.seen

	l.received = counters.ReceivedBytes
	l.sent = counters.SentBytes
	l.seen = now

	if first || answered {
		l.owed = time.Time{}
		return false
	}
	if asked && l.owed.IsZero() {
		l.owed = previous
	}
	return !l.owed.IsZero() && now.Sub(l.owed) > answerGrace
}

// answered is the peer heard otherwise than by the counters.
func (l *liveness) answered() { l.owed = time.Time{} }

// A server that answers in scraps clears what is owed often enough never to be
// gone, as under partial DPI.
const (
	starvedWindow = 3 * time.Minute
	// starvedGrace is how long an ask may wait before the wait counts.
	starvedGrace = 3 * time.Second
	// In percent of the window, apart so a share near one does not flap.
	starvedShare = 50
	servedShare  = 25
	// starvedBytes keeps a background app's long poll from reading as demand.
	starvedBytes = 16 * 1024
)

type starvedSpan struct {
	start, end time.Time
	late       time.Duration
	asked      uint64
}

// starvation judges the share of the last minutes spent waiting on an answer,
// where liveness judges only whether any came. Android's StarvedWatch.
type starvation struct {
	sent     uint64
	received uint64
	seen     time.Time
	since    time.Time
	owed     time.Time
	spans    []starvedSpan
	starving bool
}

// starved answers whether the peer, though not gone, answers too little of what
// it is asked to carry the session.
func (s *starvation) starved(counters route.Counters, now time.Time) bool {
	if s.seen.IsZero() || now.Sub(s.seen) > starvedWindow {
		s.restart(now)
		s.take(counters, now)
		return false
	}
	// Counters that start over leave the minutes behind them standing.
	if counters.SentBytes < s.sent || counters.ReceivedBytes < s.received {
		s.take(counters, now)
		return s.starving
	}
	answered := counters.ReceivedBytes != s.received
	asked := counters.SentBytes - s.sent
	span := starvedSpan{start: s.seen, end: now, asked: asked}
	switch {
	case answered:
		s.owed = time.Time{}
	case asked > 0 && s.owed.IsZero():
		s.owed = s.seen
	}
	if !s.owed.IsZero() {
		if from := later(s.seen, s.owed.Add(starvedGrace)); now.After(from) {
			span.late = now.Sub(from)
		}
	}
	s.take(counters, now)
	s.spans = append(s.spans, span)

	cut := now.Add(-starvedWindow)
	for len(s.spans) > 0 && s.spans[0].start.Before(cut) {
		s.spans = s.spans[1:]
	}
	if len(s.spans) == 0 || now.Sub(s.since) < starvedWindow {
		return s.starving
	}
	covered := now.Sub(s.spans[0].start)
	if covered <= 0 {
		return s.starving
	}
	var late time.Duration
	var demand uint64
	for _, span := range s.spans {
		late += span.late
		demand += span.asked
	}
	share := int(100 * late / covered)
	switch {
	case share >= starvedShare && demand >= starvedBytes:
		s.starving = true
	case share < servedShare:
		s.starving = false
	}
	return s.starving
}

// answered is the peer heard otherwise than by the counters. The window starts
// over so a share is not judged across the answer.
func (s *starvation) answered(now time.Time) { s.restart(now) }

func (s *starvation) restart(now time.Time) {
	s.since = now
	s.owed = time.Time{}
	s.spans = nil
	s.starving = false
}

func (s *starvation) take(counters route.Counters, now time.Time) {
	s.sent = counters.SentBytes
	s.received = counters.ReceivedBytes
	s.seen = now
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
