package tunnel

import "time"

// wallClockInterval: a reading more than half an interval late means the
// machine slept, a second witness where power events never reach the service.
const wallClockInterval = 15 * time.Second

// wallClock detects a resume from wall-clock readings and merges it with the
// system's. Readings drop the monotonic part, which a sleep may stop.
type wallClock struct {
	last   time.Time
	wokeAt time.Time
}

// read reports how far the clock jumped past the interval, and whether it
// counts as a resume. A clock set back or corrected by a few seconds does not.
func (c *wallClock) read(now time.Time) (time.Duration, bool) {
	now = now.Round(0)
	gap := now.Sub(c.last)
	first := c.last.IsZero()
	c.last = now
	if first || gap <= wallClockInterval*3/2 {
		return gap, false
	}
	c.wokeAt = now
	return gap, true
}

// resumed takes the resume the system reported, and says whether it is news:
// the clock may have told the same wake-up first.
func (c *wallClock) resumed(now time.Time) bool {
	now = now.Round(0)
	since := now.Sub(c.wokeAt)
	news := c.wokeAt.IsZero() || since < 0 || since >= wallClockInterval
	c.last = now
	c.wokeAt = now
	return news
}
