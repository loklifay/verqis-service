// Package lockwatch is a mutex that writes every goroutine's stack to the stacks
// log beside the crash log when it is held too long.
package lockwatch

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"verqis-service/internal/logging"
)

// limit exceeds any watched hold: stopping a tunnel service waits up to twenty
// seconds on the SCM, removing it ten more.
var limit = time.Minute

var writeStacks = logging.WriteStacks

// epoch keeps heldSince on the monotonic clock, which resume and time sync do
// not move.
var epoch = time.Now()

// Mutex is usable as a zero value. [Name] only says which one in the report.
type Mutex struct {
	Name string

	inner sync.Mutex

	// Since [epoch] in nanoseconds, plus one so that zero means free.
	heldSince atomic.Int64

	// Touched only by whoever holds [inner].
	alarm *time.Timer
}

func (m *Mutex) Lock() {
	m.inner.Lock()
	m.heldSince.Store(int64(time.Since(epoch)) + 1)
	if m.alarm == nil {
		m.alarm = time.AfterFunc(limit, m.report)
	} else {
		m.alarm.Reset(limit)
	}
}

func (m *Mutex) Unlock() {
	m.alarm.Stop()
	m.heldSince.Store(0)
	m.inner.Unlock()
}

// report can run after the lock was released and retaken, heldSince tells the holds apart.
func (m *Mutex) report() {
	since := m.heldSince.Load()
	if since == 0 {
		return
	}
	held := time.Since(epoch) - time.Duration(since-1)
	if held < limit {
		return
	}
	name := m.Name
	if name == "" {
		name = "a lock"
	}
	writeStacks(logging.LockStalled,
		fmt.Sprintf("%s has been held for %s", name, held.Round(time.Second)))
}
