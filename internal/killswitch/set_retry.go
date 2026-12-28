//go:build windows || linux

package killswitch

import (
	"sync"
	"time"

	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
)

// setRetry reconciles again, ever later, while a set that would not come off still stands.
// Each attempt decides from what is wanted by then.
type setRetry struct{ retry.Paced }

// after is called under mutex and answers the wait, zero with one pending.
func (r *setRetry) after(mutex *sync.Mutex, reconcileLocked func()) time.Duration {
	return r.After(firstRetry, lastRetry, func() {
		mutex.Lock()
		defer mutex.Unlock()
		r.Started()
		reconcileLocked()
	})
}

// answerClosing is the forgotten destinations a set still lets out, closed by a later
// attempt from the book as it is by then. Guarded by the owner's answering mutex.
type answerClosing struct {
	retry setRetry
	owed  bool
}

// close runs [relay], which lays the permits again without what was forgotten.
func (c *answerClosing) close(answering *sync.Mutex, relay func() error) {
	err := relay()
	if err == nil {
		c.settled()
		return
	}
	c.owed = true
	if wait := c.retry.after(answering, func() {
		if c.owed {
			c.close(answering, relay)
		}
	}); wait > 0 {
		logging.Printf("kill switch: destinations no longer answered past the tunnel stay open, trying again in %v: %v",
			wait, err)
	}
}

// settled is said once nothing forgotten is let out: a whole set went in, or came off.
func (c *answerClosing) settled() {
	c.owed = false
	c.retry.Settled()
}
