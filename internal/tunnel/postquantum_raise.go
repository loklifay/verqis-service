package tunnel

import (
	"context"
	"net/netip"
	"time"

	"verqis-service/internal/route"
)

// raisePostQuantum starts the exchange on its own goroutine, since it waits for the
// adapter's address and the first handshake after [since].
func (c *Controller) raisePostQuantum(generation int, adapter *route.Adapter, since time.Time) {
	c.mutex.Lock()
	if c.generation != generation || !c.postQuantumPlan.Wanted() || c.installation.Private.IsZero() {
		c.mutex.Unlock()
		return
	}
	exchange := postQuantumExchange{
		plan:         c.postQuantumPlan,
		installation: c.installation,
		engine:       c.liveEngine(generation),
		since:        since,
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.postQuantumCancel = cancel
	c.mutex.Unlock()

	waitForAddress := func(address netip.Addr) error {
		return adapter.WaitForAddress(address, adapterWait)
	}
	go c.startPostQuantum(ctx, generation, exchange, waitForAddress)
}
