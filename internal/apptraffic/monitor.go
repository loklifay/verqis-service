package apptraffic

import (
	"errors"
	"sync"
	"time"

	"verqis-service/internal/logging"
)

// ErrUnsupported: this platform has no source of bytes by program.
var ErrUnsupported = errors.New("counting by program is not supported here")

// ErrClosed: the service is stopping, and a trace started now would outlive it.
var ErrClosed = errors.New("the monitor is closed")

// tracer starts feeding counter and answers how to stop it. ended is told once,
// from another goroutine, of a source that stopped by itself, and never after stop.
type tracer func(counter *Counter, ended func(error)) (source, error)

// source is a running trace. losses is nil where nothing counts what it dropped.
type source struct {
	stop   func()
	losses func() (Losses, error)
	// partial is why the trace runs without telling of processes it could.
	partial error
}

// Losses are what a source dropped rather than delivered since it started, and
// the bytes it delivered that no process could be told for.
type Losses struct {
	Events  uint32
	Buffers uint32
	Unowned uint64
	Denied  uint64
}

func (l Losses) exceed(than Losses) bool {
	return l.Events > than.Events || l.Buffers > than.Buffers || l.Unowned > than.Unowned || l.Denied > than.Denied
}

// idleAfter outlasts a few missed asks of a client that asks every second, and
// ends a trace whose window went away without saying so.
const idleAfter = 10 * time.Second

// restartAfter spaces the starts of a source that would not start or keeps
// ending by itself.
const restartAfter = 10 * time.Second

// lossesSaidEvery spaces the lines of a source that keeps dropping, which the
// screen reads every second.
const lossesSaidEvery = time.Minute

// Monitor counts only while it is asked: the first ask starts a trace, and a
// trace nobody asked about for [idleAfter] stops.
type Monitor struct {
	trace  tracer
	open   opener
	hidden func(path string) bool
	rules  rules
	idle   time.Duration
	now    func() time.Time
	log    func(format string, args ...any)

	mu       sync.Mutex
	closed   bool
	counter  *Counter
	source   source
	since    time.Time
	lastRead time.Time
	timer    *time.Timer

	endedAt   time.Time
	endedWith error

	// What of the running source's losses was last said, and when.
	saidLosses     Losses
	saidLossesAt   time.Time
	saidLossFailed bool
}

// NewMonitor hides the programs [hidden] names, the service's own.
func NewMonitor(hidden func(path string) bool) *Monitor {
	return newMonitor(platformTrace, platformOpen, hidden)
}

func newMonitor(trace tracer, open opener, hidden func(path string) bool) *Monitor {
	return &Monitor{
		trace:  trace,
		open:   open,
		hidden: hidden,
		rules:  platformRules,
		idle:   idleAfter,
		now:    time.Now,
		log:    logging.Printf,
	}
}

// Reading is the bytes since Since. A new Since means counting started over.
// Taken is when the counts were read, on the monotonic clock: a rate divides
// by the time between two of them, not between their arrivals.
type Reading struct {
	Since    time.Time
	Taken    time.Time
	Programs []Program
}

// Read says each failure once as it happens, so a caller asking every second
// need not.
func (m *Monitor) Read() (Reading, error) {
	if m.trace == nil {
		return Reading{}, ErrUnsupported
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return Reading{}, ErrClosed
	}

	if m.counter == nil {
		if m.endedWith != nil && m.now().Sub(m.endedAt) < restartAfter {
			return Reading{}, m.endedWith
		}
		counter := newCounter(m.open, m.hidden, m.rules)
		source, err := m.trace(counter, func(err error) { m.sourceEnded(counter, err) })
		if err != nil {
			counter.Close()
			m.endedAt, m.endedWith = m.now(), err
			m.log("app traffic: the trace would not start: %v; tried again in %v", err, restartAfter)
			return Reading{}, err
		}
		m.counter, m.source, m.since = counter, source, m.now()
		m.endedWith = nil
		if source.partial != nil {
			m.log("app traffic: %v; the bytes of a program that exits before they arrive go to no process", source.partial)
		}
		m.saidLosses, m.saidLossesAt, m.saidLossFailed = Losses{}, time.Time{}, false
	}
	m.sayLosses()
	m.lastRead = m.now()
	if m.timer == nil {
		m.timer = time.AfterFunc(m.idle, m.expire)
	} else {
		m.timer.Reset(m.idle)
	}
	return Reading{Since: m.since, Taken: m.lastRead, Programs: m.counter.Snapshot()}, nil
}

// sayLosses writes down that the counts are short, for the measurement of
// whether the session's buffers keep up. The screen is not told.
func (m *Monitor) sayLosses() {
	var losses Losses
	if m.source.losses != nil {
		read, err := m.source.losses()
		if err != nil && !m.saidLossFailed {
			m.saidLossFailed = true
			m.log("app traffic: the losses of the trace could not be read: %v", err)
		}
		if err == nil {
			losses = read
		}
	}
	losses.Unowned, losses.Denied = m.counter.Unowned(), m.counter.Denied()
	if !losses.exceed(m.saidLosses) {
		return
	}
	if !m.saidLossesAt.IsZero() && m.now().Sub(m.saidLossesAt) < lossesSaidEvery {
		return
	}
	m.saidLosses, m.saidLossesAt = losses, m.now()
	m.log("app traffic: the trace dropped %d events and %d buffers, %d bytes went to no process and %d to processes closed to the service, since it started; the counts are short",
		losses.Events, losses.Buffers, losses.Unowned, losses.Denied)
}

// expire may run just after a Read reset the timer, so it checks the time
// itself.
func (m *Monitor) expire() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.counter == nil {
		return
	}
	if waited := m.now().Sub(m.lastRead); waited < m.idle {
		m.timer.Reset(m.idle - waited)
		return
	}
	m.end()
}

// sourceEnded drops a count that stopped growing, so it is not answered as live.
// The next read starts over under a new Since.
func (m *Monitor) sourceEnded(counter *Counter, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.counter != counter {
		return
	}
	m.end()
	m.endedAt, m.endedWith = m.now(), err
	m.log("app traffic: %v; started again in %v", err, restartAfter)
}

// Close stops a trace that is running, as the service stops, and refuses every
// read after it: a call on a connection accepted before would start another.
func (m *Monitor) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.timer != nil {
		m.timer.Stop()
	}
	if m.counter != nil {
		m.end()
	}
}

func (m *Monitor) end() {
	m.source.stop()
	m.counter.Close()
	m.counter, m.source = nil, source{}
}
