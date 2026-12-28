package killswitch

import (
	"net/netip"
	"sync"

	"verqis-service/internal/logging"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/wfp"
)

// gatePermitsOfBoth is [gatePermits] for a group of answered addresses, which
// may hold either family.
func gatePermitsOfBoth(permitted []netip.Prefix) []blockFilter {
	return append(gatePermits(permitted, familyV4), gatePermits(permitted, familyV6)...)
}

// TunnelGate keeps the programs an including list left out off the tunnel's interface:
// bound to it (IP_UNICAST_IF), one would reach the server past its routes (amnezia-client#2457).
// It sits in the driver's sublayer, whose verdict on the chosen programs it cannot outweigh.
type TunnelGate struct {
	set prefixSet[netip.Prefix]

	// The mutex keeps a permit from landing between reading [answered] and replacing the set.
	mutex    sync.Mutex
	answered map[netip.Prefix]struct{}

	// What the running gate was started with, for [TunnelGate.Retain].
	tunnelLUID   uint64
	destinations []netip.Prefix
}

func (g *TunnelGate) standsLocked() bool { return g.set.running() }

func (g *TunnelGate) startLocked(tunnelLUID uint64, destinations []netip.Prefix) error {
	if err := splittunnel.EnsureSublayers(); err != nil {
		return err
	}
	g.tunnelLUID, g.destinations = tunnelLUID, destinations
	permitted := withAnswers(destinations, g.answered, netip.Prefix.Compare)
	plan := planGate(tunnelLUID, permitted)
	engine, err := installBesideDriver("Verqis tunnel gate",
		"Keeps programs outside the including list off the tunnel",
		func(engine *wfp.Engine, application *wfp.AppID) error {
			return addAll(engine, plan, application, lifetime{sublayer: splittunnel.BaselineSublayer})
		})
	if err != nil {
		return err
	}
	g.set.replace(engine, splittunnel.BaselineSublayer, permitted)

	logging.Printf("tunnel gate: %d filters, %d rule destinations let through",
		len(plan), len(permitted))
	return nil
}

// Permit opens one more destination a name answer routed into the tunnel. It stays for
// the session unless new rules take its route back, as a program may hold the address
// past the route's lifetime. Without a running gate it does nothing.
func (g *TunnelGate) Permit(destination netip.Prefix) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	open, err := g.set.add(destination, gatePermitsOfBoth)
	if open && err == nil {
		if g.answered == nil {
			g.answered = map[netip.Prefix]struct{}{}
		}
		g.answered[destination] = struct{}{}
	}
	return err
}

func (g *TunnelGate) Release() {
	g.mutex.Lock()
	g.answered = nil
	g.mutex.Unlock()
	if _, released := g.set.release(); released {
		logging.Printf("tunnel gate: released")
	}
}
