package tunnel

import "time"

// Restart pacing: a cooldown after each restart, doubling up to the ceiling
// while nothing holds, forgotten after restartMemory.
const (
	restartCooldown = 30 * time.Second
	restartCeiling  = 5 * time.Minute
	restartMemory   = 10 * time.Minute
)

// restartPacing decides whether the tunnel may be raised again yet: a network move
// starts the count over, a silence carries it on.
type restartPacing struct {
	// at is when the last restart was taken or finished, the wait runs from its end.
	at time.Time

	// How many were taken in a row without the ground moving between them.
	spent int
}

// take answers whether a restart may happen at now, and counts it if so.
func (p *restartPacing) take(now time.Time, escalating bool) bool {
	if !escalating || now.Sub(p.at) > restartMemory {
		p.spent = 0
	}
	if !p.at.IsZero() && now.Sub(p.at) < p.wait() {
		return false
	}
	p.at = now
	p.spent++
	return true
}

// done moves the wait to start where the restart ended.
func (p *restartPacing) done(now time.Time) { p.at = now }

// forget resets the pacing after the user decided something.
func (p *restartPacing) forget() { *p = restartPacing{} }

// wait is how long a restart is refused after the one already taken.
func (p *restartPacing) wait() time.Duration {
	return doubled(restartCooldown, max(p.spent-1, 0), restartCeiling)
}

// left is how long a restart asked at now is still refused.
func (p *restartPacing) left(now time.Time) time.Duration {
	if p.at.IsZero() {
		return 0
	}
	return max(p.at.Add(p.wait()).Sub(now), 0)
}

// doubled is [first] doubled [times] times, and never more than [ceiling].
func doubled(first time.Duration, times int, ceiling time.Duration) time.Duration {
	wait := first
	for range times {
		wait *= 2
		if wait >= ceiling {
			return ceiling
		}
	}
	return wait
}
