package tunnel

import (
	"sync"
	"time"

	"verqis-service/internal/logging"
)

// pause is a tunnel down on purpose and a promise to raise it again. The timer
// lives in the service, which survives the client. Nothing is written down, so a
// reboot ends it. [killSwitchTrial] counts down by it too.
type pause struct {
	mutex sync.Mutex
	// ends carries a monotonic reading, so a wall clock change moves nothing.
	ends  time.Time
	timer *time.Timer
	// armed numbers the pauses, so a late timer does not end the next one.
	armed uint64
}

// anyPause is whichever pause runs, as a person ending one means.
const anyPause uint64 = 0

// arm sets the moment the pause ends and what happens then, and answers the
// number [onResume] is called with. A pause armed twice keeps only the second
// moment.
func (p *pause) arm(until time.Time, onResume func(armed uint64)) uint64 {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.stopTimer()
	now := time.Now()
	left := until.Sub(now)
	p.ends = now.Add(left)
	p.armed++
	armed := p.armed
	// A panic in the timer goroutine would take the kill switch filters down with the process.
	p.timer = time.AfterFunc(left, func() {
		defer logging.Recover("returning from a pause or a trial")
		onResume(armed)
	})
	return armed
}

// holds answers whether the pause [arm] numbered [armed] still runs, [anyPause] asks of whichever does.
func (p *pause) holds(armed uint64) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return !p.ends.IsZero() && (armed == anyPause || p.armed == armed)
}

func (p *pause) end() (running bool) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	running = !p.ends.IsZero()
	p.stopTimer()
	p.ends = time.Time{}
	return running
}

func (p *pause) deadline() time.Time {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.ends
}

// left is what remains of the pause, zero while none runs and at least a
// nanosecond while one does: a pause due but not yet raised still holds.
func (p *pause) left() time.Duration {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.ends.IsZero() {
		return 0
	}
	return max(time.Until(p.ends), time.Nanosecond)
}

// Called with the mutex held.
func (p *pause) stopTimer() {
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
}
