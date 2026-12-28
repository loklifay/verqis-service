package xray

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"verqis-service/internal/logging"
)

// closeLimit is well past any close of a working adapter, and a stop of the service has room for two.
const closeLimit = 10 * time.Second

var errAdapterStuck = errors.New("the adapter of the last session has not closed")

// boundedCloses gives up on a step the kernel does not return from, so the session can leave disconnecting.
// The adapter is one per process, so none is opened until it returns.
type boundedCloses struct {
	limit time.Duration
	stuck atomic.Int32
}

var adapterCloses = boundedCloses{limit: closeLimit}

// within answers whether [call] returned in time.
func (c *boundedCloses) within(doing string, call func()) bool {
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		defer logging.Recover(doing)
		call()
	}()

	timer := time.NewTimer(c.limit)
	defer timer.Stop()
	select {
	case <-returned:
		return true
	case <-timer.C:
	}

	c.stuck.Add(1)
	logging.WriteStacks(logging.AdapterStuck, fmt.Sprintf("xray: %s has not ended in %s", doing, c.limit))
	go func() {
		<-returned
		c.stuck.Add(-1)
		logging.Printf("xray: %s ended after all", doing)
	}()
	return false
}
