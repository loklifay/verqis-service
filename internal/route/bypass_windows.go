package route

import (
	"errors"
	"net/netip"
	"slices"
	"sync"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Metric zero: these win against the tunnel's `/0` by being more specific.
const bypassMetric = 0

// Bypass tracks the prefixes laid on the physical interface past the tunnel. Unlike the
// tun adapter's routes they outlive the session and must be removed by hand.
type Bypass struct {
	mutex   sync.Mutex
	entries []entry

	// ledger is where the set is written down before it is laid, so a crash leaves a record to take back.
	ledger Ledger
}

func (b *Bypass) RecordIn(path string) { b.ledger.RecordIn(path) }

// ClearLeftover takes back what the record names, as a set a crash left standing
// would carry the excluded countries past the tunnel and the kill switch.
func (b *Bypass) ClearLeftover() { b.ledger.ClearLeftover() }

// Pending is how many routes of an earlier set would not go and wait to be tried again.
func (b *Bypass) Pending() int { return b.ledger.Pending() }

// Lay replaces the set with [prefixes] via [physical] and answers how many went in and which
// prefixes are stranded: their family has no way out on this network.
func (b *Bypass) Lay(
	physical Physical, prefixes []netip.Prefix, current func() bool,
) (int, []netip.Prefix, error) {
	entries, stranded := planBypass(physical, prefixes)

	b.mutex.Lock()
	defer b.mutex.Unlock()

	// Only the difference moves, as taking thousands of routes down sends the excluded ranges into the tunnel.
	fresh, stale := Difference(b.entries, entries)
	laid, notOurs, err := b.ledger.lay(fresh, bypassMetric, current)
	if errors.Is(err, ErrUnrecorded) {
		// Nothing new went in, what the new set drops may still go.
		_ = b.ledger.remove(stale)
		b.entries, _ = Difference(fresh, entries)
		return len(b.entries), stranded, err
	}
	if errors.Is(err, ErrSessionEnded) {
		// Half a set for a session that is over: none of it is wanted.
		_ = b.ledger.remove(slices.Concat(b.entries, fresh))
		b.entries = nil
		return laid, stranded, err
	}
	// What is not ours or did not go in leaves the set, so the next set lays it again.
	b.entries = slices.DeleteFunc(entries, func(item entry) bool {
		_, gone := notOurs[item]
		return gone
	})
	// After the new ones, so a range moving to another way out is never left without one.
	_ = b.ledger.remove(stale)
	return laid + len(entries) - len(fresh), stranded, err
}

// planBypass assigns each prefix its interface and next hop, apart from laying
// so it can be tested.
func planBypass(physical Physical, prefixes []netip.Prefix) ([]entry, []netip.Prefix) {
	var stranded []netip.Prefix
	entries := make([]entry, 0, len(prefixes))
	for _, prefix := range prefixes {
		way, found := physical.WayFor(prefix)
		if !found {
			// Hosts of a local range are reached on-link, a network without the family has none of them.
			if !onLinkScope(prefix) {
				stranded = append(stranded, prefix)
			}
			continue
		}
		entries = append(entries, entry{
			destination: prefix.Masked(),
			luid:        winipcfg.LUID(way.LUID),
			nextHop:     way.NextHop,
		})
	}
	return entries, stranded
}

// Clear removes the set. A route that will not go stays in the record for later.
func (b *Bypass) Clear() {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	_ = b.ledger.remove(b.entries)
	b.entries = nil
}

func (b *Bypass) Count() int {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return len(b.entries)
}
