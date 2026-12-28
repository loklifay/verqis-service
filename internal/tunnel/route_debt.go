package tunnel

import (
	"net/netip"
	"sync"
	"time"

	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
)

const (
	firstRouteRetry = 5 * time.Second
	lastRouteRetry  = 5 * time.Minute
)

// routeDebt is the tunnel routes a live change let go of that would not
// delete. They carry addresses into a tunnel that no longer accepts them, so
// they are tried again for as long as the session lasts.
type routeDebt struct {
	mutex sync.Mutex
	owed  map[netip.Prefix]struct{}

	// remove answers which prefixes stayed, current whether the owing session still runs.
	remove  func([]netip.Prefix) []netip.Prefix
	current func() bool

	retry.Paced
}

// owe adds [stayed] to what is tried again. A debt of an earlier session is
// dropped, as its adapter took its routes with it.
func (d *routeDebt) owe(stayed []netip.Prefix, remove func([]netip.Prefix) []netip.Prefix, current func() bool) {
	if len(stayed) == 0 {
		return
	}
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.current == nil || !d.current() {
		d.owed = map[netip.Prefix]struct{}{}
		d.Settled()
	}
	d.remove, d.current = remove, current
	if d.owed == nil {
		d.owed = map[netip.Prefix]struct{}{}
	}
	for _, prefix := range stayed {
		d.owed[prefix] = struct{}{}
	}
	d.laterLocked()
}

// forgive drops [wanted] from the debt: a change that names a route again
// lays it, and a retry must not take it back.
func (d *routeDebt) forgive(wanted []netip.Prefix) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	for _, prefix := range wanted {
		delete(d.owed, prefix)
	}
}

func (d *routeDebt) pending() int {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return len(d.owed)
}

func (d *routeDebt) laterLocked() {
	if len(d.owed) == 0 {
		d.Settled()
		return
	}
	d.After(firstRouteRetry, lastRouteRetry, d.retry)
}

// retry removes under the mutex, so a [forgive] cannot land between reading
// the debt and taking a route the next change wants.
func (d *routeDebt) retry() {
	defer logging.Recover("taking back tunnel routes that would not delete")
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.Started()
	if !d.current() {
		d.owed = nil
		d.Settled()
		return
	}
	owed := make([]netip.Prefix, 0, len(d.owed))
	for prefix := range d.owed {
		owed = append(owed, prefix)
	}
	stayed := d.remove(owed)
	d.owed = make(map[netip.Prefix]struct{}, len(stayed))
	for _, prefix := range stayed {
		d.owed[prefix] = struct{}{}
	}
	if len(stayed) > 0 {
		logging.Printf("name routing: %d routes the sites no longer name still stay; tried again", len(stayed))
	}
	d.laterLocked()
}

// layDebt is a route set that went in only partly. The session stays up and
// reports the failure, and what is missing is laid again on [routeDebt]'s spacing.
type layDebt struct {
	mutex sync.Mutex

	// lay tries the whole set again and answers whether all of it stands, then paid runs.
	lay     func() bool
	paid    func()
	current func() bool

	retry.Paced
}

// owe replaces whatever an earlier session owed.
func (d *layDebt) owe(lay func() bool, paid func(), current func() bool) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.lay, d.paid, d.current = lay, paid, current
	d.Settled()
	d.laterLocked()
}

// now tries at once rather than at the next turn: another network may have
// the way out this one lacked.
func (d *layDebt) now() {
	d.mutex.Lock()
	owed := d.lay != nil
	d.mutex.Unlock()
	if owed {
		d.retry()
	}
}

func (d *layDebt) owed() bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.lay != nil
}

func (d *layDebt) laterLocked() {
	d.After(firstRouteRetry, lastRouteRetry, d.retried)
}

func (d *layDebt) retried() {
	d.mutex.Lock()
	d.Started()
	d.mutex.Unlock()
	d.retry()
}

// retry lays under the mutex, so a debt a new session owes cannot be paid with
// the old session's set.
func (d *layDebt) retry() {
	defer logging.Recover("laying routes that went in only partly")
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.lay == nil {
		return
	}
	if !d.current() {
		d.lay, d.paid = nil, nil
		d.Settled()
		return
	}
	if !d.lay() {
		d.laterLocked()
		return
	}
	paid := d.paid
	d.lay, d.paid = nil, nil
	d.Settled()
	paid()
}
