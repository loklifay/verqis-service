package route

import (
	"errors"
	"net/netip"
	"slices"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
)

// Bypass is the set of prefixes thrown out of the tunnel's table: a lookup that
// meets one goes on to the main table, whichever network is under the tunnel
// now, so a move lays nothing again.
type Bypass struct {
	mutex  sync.Mutex
	routes []*netlink.Route

	// stale are routes of an earlier set that would not delete, a prefix the rules dropped still leaves past the tunnel.
	stale []*netlink.Route
	retry retry.Paced

	// Nil for the system's, a test stands in its own.
	remove func(*netlink.Route) error
}

// RecordIn and ClearLeftover keep nothing on Linux: [Leftover] takes the
// service's routes out of the tunnel's table, the throw routes with them.
func (b *Bypass) RecordIn(string) {}

func (b *Bypass) ClearLeftover() {}

// Pending is how many routes of an earlier set would not go and wait to be tried
// again.
func (b *Bypass) Pending() int {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return len(b.stale)
}

// Lay replaces the set with [prefixes] and answers how many went in and which are
// stranded, as on Windows.
func (b *Bypass) Lay(
	physical Physical, prefixes []netip.Prefix, current func() bool,
) (int, []netip.Prefix, error) {
	routes, stranded := planBypass(physical, prefixes)

	b.mutex.Lock()
	defer b.mutex.Unlock()
	stale := staleRoutes(b.routes, routes)
	b.routes = slices.Concat(routes, stale)
	// Replaced in place before the stale ones go, so a kept range never falls into the tunnel.
	laid, err := lay(routes, current)
	if errors.Is(err, ErrSessionEnded) {
		b.clearLocked()
		return laid, stranded, err
	}
	b.stale = staleRoutes(slices.Concat(b.stale, stale), routes)
	b.routes = routes
	if failure := b.retryLocked(); failure != nil {
		logging.Printf("routes: %d routes past the tunnel would not be taken back; tried again: %v",
			len(b.stale), failure)
	}
	b.retryLaterLocked()
	return laid, stranded, err
}

// retryLocked deletes what it can of [Bypass.stale] and answers the first
// failure.
func (b *Bypass) retryLocked() error {
	var failure error
	kept := b.stale[:0]
	for _, route := range b.stale {
		err := b.removeRoute(route)
		if err == nil || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
			continue
		}
		kept = append(kept, route)
		if failure == nil {
			failure = err
		}
	}
	clear(b.stale[len(kept):])
	b.stale = kept
	return failure
}

func (b *Bypass) retryLaterLocked() {
	if len(b.stale) == 0 {
		b.retry.Settled()
		return
	}
	b.retry.After(firstStaleRetry, lastStaleRetry, b.retryStale)
}

func (b *Bypass) retryStale() {
	defer logging.Recover("taking back bypass routes that would not delete")
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.retry.Started()
	_ = b.retryLocked()
	b.retryLaterLocked()
}

func (b *Bypass) removeRoute(route *netlink.Route) error {
	if b.remove != nil {
		return b.remove(route)
	}
	return netlink.RouteDel(route)
}

// staleRoutes answers what of [held] the [wanted] set no longer has.
func staleRoutes(held, wanted []*netlink.Route) []*netlink.Route {
	wanting := make(map[string]bool, len(wanted))
	for _, route := range wanted {
		wanting[route.Dst.String()] = true
	}
	var stale []*netlink.Route
	for _, route := range held {
		if !wanting[route.Dst.String()] {
			stale = append(stale, route)
		}
	}
	return stale
}

func planBypass(physical Physical, prefixes []netip.Prefix) ([]*netlink.Route, []netip.Prefix) {
	var stranded []netip.Prefix
	routes := make([]*netlink.Route, 0, len(prefixes))
	for _, prefix := range prefixes {
		if way, index, _, found := physical.ThroughGateway(prefix); found {
			routes = append(routes, gatewayRoute(prefix, way.NextHop, index))
			continue
		}
		gateway := physical.V6
		if prefix.Addr().Is4() {
			gateway = physical.V4
		}
		if !gateway.Found() {
			if !onLinkScope(prefix) {
				stranded = append(stranded, prefix)
			}
			continue
		}
		routes = append(routes, throwRoute(prefix))
	}
	return routes, stranded
}

// gatewayRoute leads [prefix] to [gateway] in the tunnel's table, where the main table may know no way to it.
// On-link, as the gateway lies on a subnet of the link and the tunnel's table holds no route to it.
func gatewayRoute(prefix netip.Prefix, gateway netip.Addr, index uint32) *netlink.Route {
	return &netlink.Route{
		Dst:       ipNetOf(prefix.Masked()),
		Gw:        gateway.AsSlice(),
		LinkIndex: int(index),
		Table:     Table,
		Flags:     int(netlink.FLAG_ONLINK),
		Protocol:  Protocol,
	}
}

func throwRoute(prefix netip.Prefix) *netlink.Route {
	return &netlink.Route{
		Dst:      ipNetOf(prefix.Masked()),
		Table:    Table,
		Type:     unix.RTN_THROW,
		Protocol: Protocol,
	}
}

func (b *Bypass) Clear() {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.clearLocked()
}

func (b *Bypass) Count() int {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return len(b.routes)
}

func (b *Bypass) clearLocked() {
	for _, route := range slices.Concat(b.routes, b.stale) {
		_ = b.removeRoute(route)
	}
	b.routes, b.stale = nil, nil
	b.retry.Settled()
}
