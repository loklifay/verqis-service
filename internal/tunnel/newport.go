package tunnel

import "time"

// stallBytes and stallFor are the Android service's stall: this much left while
// nothing arrived for this long.
const (
	stallBytes = 32 * 1024
	stallFor   = 10 * time.Second

	// keysExpire is WireGuard's RejectAfterTime, past which a handshake raises the session anyway.
	keysExpire = 180 * time.Second

	// newPortSpacing is one handshake retry cycle of the engine, RekeyAttemptTime.
	newPortSpacing = 90 * time.Second
)

// portWatch decides when the sockets that leave the machine go on a new local
// port: a middlebox keeps its verdict per five-tuple, and the engine retries
// from the same one for as long as it lives.
type portWatch struct {
	seen             bool
	received         uint64
	sentWhenReceived uint64
	receivedAt       time.Time
	movedAt          time.Time
}

// due reads one sample of the session and answers whether it moves now. A move
// starts the watch over, as the counters do not.
func (w *portWatch) due(now time.Time, received, sent uint64, handshake time.Time, woke bool) bool {
	stalled := w.stalled(now, received, sent, handshake)
	slept := woke && !handshake.IsZero() && now.Sub(handshake) > keysExpire
	if !stalled && !slept {
		return false
	}
	if !w.movedAt.IsZero() && now.Sub(w.movedAt) < newPortSpacing {
		return false
	}
	w.movedAt = now
	w.mark(now, received, sent)
	return true
}

func (w *portWatch) stalled(now time.Time, received, sent uint64, handshake time.Time) bool {
	// Still coming up, the handshake timeout gives up on that.
	if handshake.IsZero() || !w.seen || received != w.received || sent < w.sentWhenReceived {
		w.mark(now, received, sent)
		return false
	}
	return sent-w.sentWhenReceived >= stallBytes && now.Sub(w.receivedAt) >= stallFor
}

func (w *portWatch) mark(now time.Time, received, sent uint64) {
	w.seen, w.received, w.sentWhenReceived, w.receivedAt = true, received, sent, now
}
