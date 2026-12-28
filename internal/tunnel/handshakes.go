package tunnel

import "time"

// HandshakeHistory is what a session's handshakes looked like: how many
// completed and the widest wait between two of them.
type HandshakeHistory struct {
	Last   time.Time
	Count  int
	Widest time.Duration
}

// note takes the engine's latest handshake, read once per poll. The same one
// read twice counts once.
func (h *HandshakeHistory) note(at time.Time) {
	if at.IsZero() || at.Equal(h.Last) {
		return
	}
	if !h.Last.IsZero() {
		h.Widest = max(h.Widest, at.Sub(h.Last))
	}
	h.Last = at
	h.Count++
}
