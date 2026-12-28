//go:build windows || linux

package killswitch

// Start opens the set with the addresses and countries a rule named while
// [current] holds, or answers [ErrSessionGone]. An empty set still opens for
// names resolved later through [RefusalGuard.Refuse].
func (g *RefusalGuard) Start(refusals Refusals, current func() bool) error {
	return g.turn.install(current, func() error { return g.start(ruleRefusals, refusals, false) })
}

// Replace gives the set [refusals] in place of what it was opened with, keeping
// what answers refused since. The new ones stand before the old come down.
func (g *RefusalGuard) Replace(refusals Refusals, current func() bool) error {
	return g.turn.install(current, func() error { return g.start(ruleRefusals, refusals, true) })
}

func (g *RefusalGuard) Release() {
	g.turn.release(g.release)
}

// ReleaseFor takes the set down while [current] holds, and leaves a later
// session's set standing.
func (g *RefusalGuard) ReleaseFor(current func() bool) {
	g.turn.releaseFor(current, g.release)
}
