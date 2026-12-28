//go:build windows || linux

package killswitch

import "net/netip"

// Start installs the gate with the destinations rules already send into the
// tunnel. A running one is replaced, keeping what answers opened since, unless it
// already stands so.
func (g *TunnelGate) Start(tunnelLUID uint64, permitted []netip.Prefix) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if gateStands(g.standsLocked(), g.tunnelLUID, g.destinations, tunnelLUID, permitted) {
		return nil
	}
	return g.startLocked(tunnelLUID, permitted)
}

// Retain closes what answers opened and the routes [standing] no longer carry
// into the tunnel. A route that merely expired keeps its address open, new rules
// that send its name elsewhere do not.
func (g *TunnelGate) Retain(standing []netip.Prefix) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	kept, dropped := retained(g.answered, standing)
	if !dropped {
		return nil
	}
	g.answered = kept
	if !g.standsLocked() {
		return nil
	}
	return g.startLocked(g.tunnelLUID, g.destinations)
}
