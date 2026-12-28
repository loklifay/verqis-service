//go:build windows || linux

package killswitch

import "net/netip"

// StrandedGuard refuses what a rule sends past the tunnel where the network has
// no way out for its family and the tunnel would carry it instead. Each network
// replaces the set whole, so a family the network gains is let out again.
type StrandedGuard struct {
	guard RefusalGuard
}

// Start replaces the set while [current] holds, or answers [ErrSessionGone].
func (g *StrandedGuard) Start(networks []netip.Prefix, current func() bool) error {
	return g.guard.turn.install(current, func() error {
		return g.guard.start(strandedRefusals, Refusals{Networks: networks}, false)
	})
}

func (g *StrandedGuard) Release() { g.guard.Release() }

func (g *StrandedGuard) ReleaseFor(current func() bool) { g.guard.ReleaseFor(current) }
