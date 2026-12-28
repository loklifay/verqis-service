package dnsroute

import (
	"container/heap"
	"net/netip"
	"time"
)

// expiry is a recent address's moment in [expiries]. An address answered again
// is pushed again rather than moved, and the older entry, whose moment no longer
// matches the address's, is passed over when it surfaces.
type expiry struct {
	destination netip.Prefix
	at          time.Time
}

// expiries orders the recent addresses by when they expire, so a full cache
// gives one up without walking all of them.
type expiries []expiry

func (e expiries) Len() int           { return len(e) }
func (e expiries) Less(i, j int) bool { return e[i].at.Before(e[j].at) }
func (e expiries) Swap(i, j int)      { e[i], e[j] = e[j], e[i] }
func (e *expiries) Push(item any)     { *e = append(*e, item.(expiry)) }

func (e *expiries) Pop() any {
	old := *e
	last := old[len(old)-1]
	*e = old[:len(old)-1]
	return last
}

// note keeps the moment [destination] now expires at, which [Observer.recent]
// must already hold: past twice the addresses it describes, the passed-over
// entries are dropped in one rebuild from it.
func (o *Observer) note(destination netip.Prefix, at time.Time) {
	heap.Push(&o.expiring, expiry{destination: destination, at: at})
	if len(o.expiring) <= 2*len(o.recent)+mostRecentAddresses/8 {
		return
	}
	o.expiring = o.expiring[:0]
	for destination, recent := range o.recent {
		o.expiring = append(o.expiring, expiry{destination: destination, at: recent.expires})
	}
	heap.Init(&o.expiring)
}

// earliest takes the first entry that still describes its address, or false
// once none is left. Called with the mutex held.
func (o *Observer) earliest() (expiry, bool) {
	for len(o.expiring) > 0 {
		first := o.expiring[0]
		if recent, known := o.recent[first.destination]; known && recent.expires.Equal(first.at) {
			return first, true
		}
		heap.Pop(&o.expiring)
	}
	return expiry{}, false
}
