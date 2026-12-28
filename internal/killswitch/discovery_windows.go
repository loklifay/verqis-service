package killswitch

import (
	"sync"

	"verqis-service/internal/logging"
	"verqis-service/internal/wfp"
)

// DiscoveryGuard keeps discovery off the tunnel's interface for the session,
// whatever the kill switch mode. A failure leaves the tunnel up, it guards names only.
type DiscoveryGuard struct {
	mutex  sync.Mutex
	engine *wfp.Engine
	luid   uint64
}

// Start installs the set for [tunnelLUID]. The same adapter again is a no-op,
// another one replaces the set once the new filters stand.
func (g *DiscoveryGuard) Start(tunnelLUID uint64) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if g.engine != nil && g.luid == tunnelLUID {
		return nil
	}
	plan := planDiscovery(tunnelLUID)
	sublayer, err := newSublayerKey()
	if err != nil {
		return err
	}
	engine, err := installDynamicSet("Verqis discovery",
		"Keeps discovery of the local network off the tunnel",
		wfp.Sublayer{
			Key:         sublayer,
			Name:        "Verqis-Discovery-Sublayer",
			Description: "Refuses discovery groups on the tunnel adapter",
		},
		func(engine *wfp.Engine, application *wfp.AppID) error {
			return addAll(engine, plan, application, lifetime{sublayer: sublayer})
		})
	if err != nil {
		return err
	}
	previous := g.engine
	g.engine, g.luid = engine, tunnelLUID
	if previous != nil {
		previous.Close()
	}
	logging.Printf("discovery: %d filters keep the discovery groups off the tunnel", len(plan))
	return nil
}

// Sweep has nothing to take down: a dynamic session ends with its process.
func (*DiscoveryGuard) Sweep() {}

func (g *DiscoveryGuard) Release() {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if g.engine == nil {
		return
	}
	g.engine.Close()
	g.engine, g.luid = nil, 0
	logging.Printf("discovery: released")
}
