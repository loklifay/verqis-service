package killswitch

import (
	"sync"

	"verqis-service/internal/logging"
)

// DiscoveryGuard keeps discovery off the tunnel's interface for the session.
// Without the LAN bypass the tunnel's table takes 224.0.0.0/24 and 239.255.255.250
// with its default route. A failure leaves the tunnel up, it guards names only.
type DiscoveryGuard struct {
	mutex sync.Mutex
	set   nftSet
	index uint64
}

const discoverySet = "discovery"

// Sweep takes down a set an earlier run left: nftables keeps it after the
// process is gone, on an interface index another device may get.
func (g *DiscoveryGuard) Sweep() {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.set.name, g.index = discoverySet, 0
	if err := g.set.remove(); err != nil {
		logging.Printf("discovery: what an earlier run left did not come off: %v", err)
	}
}

// Start installs the set for the interface [tunnelIndex]. The same one again is a no-op.
func (g *DiscoveryGuard) Start(tunnelIndex uint64) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if g.index == tunnelIndex && g.index != 0 {
		return nil
	}
	g.set.name = discoverySet
	plan := planDiscovery(tunnelIndex)
	if err := g.set.install(rulesOf(plan)); err != nil {
		return err
	}
	g.index = tunnelIndex
	logging.Printf("discovery: %d rules keep the discovery groups off the tunnel", len(plan))
	return nil
}

func (g *DiscoveryGuard) Release() {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if g.index == 0 {
		return
	}
	g.index = 0
	if err := g.set.remove(); err != nil {
		logging.Printf("discovery: the set did not come down: %v", err)
		return
	}
	logging.Printf("discovery: released")
}
