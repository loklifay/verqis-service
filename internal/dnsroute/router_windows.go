package dnsroute

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"verqis-service/internal/logging"
	"verqis-service/internal/route"
)

// hostMetric is the lowest, so a host route beats the default route covering it.
const hostMetric = 0

// HostRouter installs host routes on the tunnel or past it.
type HostRouter struct {
	tunnel winipcfg.LUID

	// ledger records every route before it is laid, as one past the tunnel outlives a crashed service.
	ledger hostLedger

	// physical changes with the network, turns counts its changes so an [HostRouter.Add] that chose its ways before one moves what it laid.
	mutex    sync.Mutex
	physical route.Physical
	turns    uint64

	// laid is where each route went, so it is taken back from there after the way out moved.
	laid map[netip.Prefix]route.Way
	// leaving are routes let go of that would not delete, the ledger tries them again.
	leaving map[netip.Prefix]route.HostRoute

	// moving lets one move of the laid routes run at a time.
	moving sync.Mutex
}

type hostLedger interface {
	AddAll(routes []route.HostRoute, metric uint32) map[route.HostRoute]error
	RemoveAll(routes []route.HostRoute) error
	// Leaving answers whether [host] was let go of and still stands.
	Leaving(host route.HostRoute) bool
}

// A nil [ledger] keeps the record in memory alone.
func NewHostRouter(tunnel uint64, physical route.Physical, ledger *route.Ledger) *HostRouter {
	if ledger == nil {
		ledger = &route.Ledger{}
	}
	return &HostRouter{
		tunnel:   winipcfg.LUID(tunnel),
		ledger:   ledger,
		physical: physical,
		laid:     map[netip.Prefix]route.Way{},
	}
}

// SetPhysical points future routes at the current way out. The caller removes the old ones afterwards.
func (r *HostRouter) SetPhysical(physical route.Physical) {
	r.mutex.Lock()
	r.physical = physical
	r.turns++
	r.mutex.Unlock()
}

// Follow points future routes at [physical] and moves each laid past the tunnel whose way
// it changed, the new route in before the old goes. A move that did not go in keeps the old
// route, is answered as an error and is made by the next Follow.
func (r *HostRouter) Follow(physical route.Physical) error {
	r.mutex.Lock()
	r.physical = physical
	r.turns++
	r.mutex.Unlock()
	return r.follow(nil)
}

// Refollow makes the moves an earlier Follow left undone, by the way out of now.
func (r *HostRouter) Refollow() error {
	return r.follow(nil)
}

// follow moves the laid routes the current way out sends elsewhere. [only], when not nil, narrows it.
func (r *HostRouter) follow(only map[netip.Prefix]bool) error {
	r.moving.Lock()
	defer r.moving.Unlock()
	r.mutex.Lock()
	moves := movesFor(r.laid, uint64(r.tunnel), r.physical)
	r.mutex.Unlock()
	if only != nil {
		moves = slices.DeleteFunc(moves, func(move hostMove) bool { return !only[move.from.Destination] })
	}
	if len(moves) == 0 {
		return nil
	}

	fresh := make([]route.HostRoute, 0, len(moves))
	for _, move := range moves {
		fresh = append(fresh, move.to)
	}
	refused := r.ledger.AddAll(fresh, hostMetric)

	var old, orphaned []route.HostRoute
	var unmoved []error
	r.mutex.Lock()
	for _, move := range moves {
		err, failed := refused[move.to]
		foreign := errors.Is(err, route.ErrForeign)
		if failed && !foreign {
			unmoved = append(unmoved, fmt.Errorf("%v: %w", move.to.Destination, err))
			continue
		}
		if r.laid[move.from.Destination] != wayOf(move.from) {
			// Taken back or moved while the new one went in.
			if !foreign {
				orphaned = append(orphaned, move.to)
			}
			continue
		}
		if foreign {
			// The way is a route that stood already, not ours to take back.
			delete(r.laid, move.from.Destination)
		} else {
			r.laid[move.to.Destination] = wayOf(move.to)
		}
		old = append(old, move.from)
	}
	r.mutex.Unlock()
	return errors.Join(append(unmoved, r.ledger.RemoveAll(append(old, orphaned...)))...)
}

type hostMove struct{ from, to route.HostRoute }

// movesFor answers which of the [laid] routes past the tunnel [physical] sends another way.
// One whose family has no way out any more stays for the move of the network to take back.
func movesFor(laid map[netip.Prefix]route.Way, tunnel uint64, physical route.Physical) []hostMove {
	var moves []hostMove
	for destination, way := range laid {
		if way.LUID == tunnel {
			continue
		}
		next, found := physical.WayFor(destination)
		if !found || next == way {
			continue
		}
		moves = append(moves, hostMove{
			from: route.HostRoute{Destination: destination, LUID: way.LUID, NextHop: way.NextHop},
			to:   route.HostRoute{Destination: destination, LUID: next.LUID, NextHop: next.NextHop},
		})
	}
	return moves
}

func wayOf(host route.HostRoute) route.Way {
	return route.Way{LUID: host.LUID, NextHop: host.NextHop}
}

// Add refuses a destination whose family has no way out, so the observer records no
// route that is not there.
func (r *HostRouter) Add(routes []Route) map[netip.Prefix]error {
	failed := map[netip.Prefix]error{}
	ways := make([]route.HostRoute, 0, len(routes))
	r.mutex.Lock()
	turns := r.turns
	r.mutex.Unlock()
	for _, wanted := range routes {
		if wanted.Direction == DirectionBlock {
			// A route cannot refuse, it would send the traffic into the tunnel.
			failed[wanted.Destination] = fmt.Errorf("dnsroute: %v is refused rather than routed", wanted.Destination)
			continue
		}
		luid, nextHop := r.targetFor(wanted.Destination, wanted.Direction)
		if luid == 0 {
			failed[wanted.Destination] = fmt.Errorf("dnsroute: nothing carries %v past the tunnel", wanted.Destination)
			continue
		}
		ways = append(ways, route.HostRoute{Destination: wanted.Destination, LUID: uint64(luid), NextHop: nextHop})
	}
	if len(ways) == 0 {
		return failed
	}
	refused := r.ledger.AddAll(ways, hostMetric)
	laid := map[netip.Prefix]bool{}
	r.mutex.Lock()
	for _, way := range ways {
		if err, found := refused[way]; found {
			// Past the tunnel the way may be another adapter's own host route.
			if !errors.Is(err, route.ErrForeign) || way.LUID == uint64(r.tunnel) {
				failed[way.Destination] = err
			}
			continue
		}
		r.laid[way.Destination] = wayOf(way)
		delete(r.leaving, way.Destination)
		laid[way.Destination] = true
	}
	turned := r.turns != turns
	r.mutex.Unlock()
	if turned {
		if err := r.follow(laid); err != nil {
			logging.Printf("name routing: routes laid while the way out moved stay on the old way: %v", err)
		}
	}
	return failed
}

// Remove lets the routes go at once. One that will not delete stays in the ledger,
// which tries it again, and is answered in [PartlyRemoved] until it has gone.
func (r *HostRouter) Remove(destinations []netip.Prefix) error {
	ways := make([]route.HostRoute, 0, len(destinations))
	var asked []route.HostRoute
	r.mutex.Lock()
	for _, destination := range destinations {
		if way, known := r.laid[destination]; known {
			ways = append(ways, route.HostRoute{Destination: destination, LUID: way.LUID, NextHop: way.NextHop})
			delete(r.laid, destination)
		} else if host, leaving := r.leaving[destination]; leaving {
			asked = append(asked, host)
		}
	}
	r.mutex.Unlock()
	var err error
	if len(ways) > 0 {
		err = r.ledger.RemoveAll(ways)
	}
	var stayed []route.HostRoute
	for _, host := range slices.Concat(ways, asked) {
		if r.ledger.Leaving(host) {
			stayed = append(stayed, host)
		}
	}
	r.mutex.Lock()
	for _, host := range asked {
		delete(r.leaving, host.Destination)
	}
	if len(stayed) > 0 && r.leaving == nil {
		r.leaving = map[netip.Prefix]route.HostRoute{}
	}
	left := make(map[netip.Prefix]struct{}, len(stayed))
	for _, host := range stayed {
		r.leaving[host.Destination] = host
		left[host.Destination] = struct{}{}
	}
	r.mutex.Unlock()
	if len(stayed) == 0 {
		return nil
	}
	if err == nil {
		err = errors.New("dnsroute: routes let go of earlier still stand")
	}
	return &PartlyRemoved{Stayed: left, Err: err}
}

// Only a bypass leaves past the tunnel, so an unknown direction stays in it.
func (r *HostRouter) targetFor(
	destination netip.Prefix,
	direction Direction,
) (winipcfg.LUID, netip.Addr) {
	if direction != DirectionBypass {
		return r.tunnel, unspecifiedFor(destination)
	}
	r.mutex.Lock()
	way, _ := r.physical.WayFor(destination)
	r.mutex.Unlock()
	return winipcfg.LUID(way.LUID), way.NextHop
}

func unspecifiedFor(destination netip.Prefix) netip.Addr {
	if destination.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}
