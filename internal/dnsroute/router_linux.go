package dnsroute

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"verqis-service/internal/route"
)

// HostRouter puts host routes into the tunnel's table: through the tunnel, or
// thrown out of it to the main table, which knows the way past.
type HostRouter struct {
	tunnel int

	mutex    sync.Mutex
	physical route.Physical
}

// The ledger is the Windows one's: these routes carry [route.Protocol], by
// which [route.Leftover] finds them.
func NewHostRouter(tunnel uint64, physical route.Physical, _ *route.Ledger) *HostRouter {
	return &HostRouter{tunnel: int(tunnel), physical: physical}
}

func (r *HostRouter) SetPhysical(physical route.Physical) {
	r.mutex.Lock()
	r.physical = physical
	r.mutex.Unlock()
}

// Follow moves nothing: a thrown route names no way, the main table picks it.
func (r *HostRouter) Follow(physical route.Physical) error {
	r.SetPhysical(physical)
	return nil
}

// Refollow moves nothing, as Follow does not.
func (r *HostRouter) Refollow() error { return nil }

// Add refuses a destination whose family has no way out, so the observer records
// no route that is not there.
func (r *HostRouter) Add(routes []Route) map[netip.Prefix]error {
	failed := map[netip.Prefix]error{}
	for _, wanted := range routes {
		if err := r.add(wanted.Destination, wanted.Direction); err != nil {
			failed[wanted.Destination] = err
		}
	}
	return failed
}

func (r *HostRouter) add(destination netip.Prefix, direction Direction) error {
	if direction == DirectionBlock {
		return fmt.Errorf("dnsroute: %v is refused rather than routed", destination)
	}
	entry := r.routeFor(destination, direction == DirectionBypass)
	if direction == DirectionBypass && !r.wayOut(destination) {
		return fmt.Errorf("dnsroute: nothing carries %v past the tunnel", destination)
	}
	return netlink.RouteReplace(entry)
}

// Remove takes either kind away. The one that is not there is no error.
func (r *HostRouter) Remove(destinations []netip.Prefix) error {
	var failures []error
	for _, destination := range destinations {
		for _, bypass := range []bool{false, true} {
			if err := netlink.RouteDel(r.routeFor(destination, bypass)); err != nil &&
				!errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
				failures = append(failures, err)
				break
			}
		}
	}
	return errors.Join(failures...)
}

func (r *HostRouter) routeFor(destination netip.Prefix, bypass bool) *netlink.Route {
	network := &net.IPNet{
		IP:   net.IP(destination.Masked().Addr().AsSlice()),
		Mask: net.CIDRMask(destination.Bits(), destination.Addr().BitLen()),
	}
	if bypass {
		return &netlink.Route{Dst: network, Table: route.Table, Type: unix.RTN_THROW, Protocol: route.Protocol}
	}
	return &netlink.Route{
		Dst:       network,
		Table:     route.Table,
		LinkIndex: r.tunnel,
		Scope:     netlink.SCOPE_LINK,
		Protocol:  route.Protocol,
	}
}

func (r *HostRouter) wayOut(destination netip.Prefix) bool {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	_, found := r.physical.WayFor(destination)
	return found
}
