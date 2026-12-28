package xray

import (
	"fmt"
	"net/netip"

	"verqis-service/internal/route"
)

// Hop is a first hop of the other family, a WireGuard tunnel whose loopback
// door the core dials its server through.
type Hop interface {
	// Rebind moves the hop's own sockets to the way out of the machine now.
	Rebind(physical route.Physical) error
	Close()
}

func raiseHop(config *Config, physical route.Physical) (Hop, error) {
	if config.Hop == nil {
		return nil, nil
	}
	hop, err := config.Hop(physical)
	if err != nil {
		return nil, fmt.Errorf("%w: the first hop: %v", ErrStartFailed, err)
	}
	return hop, nil
}

func closeHop(hop Hop) {
	if hop != nil {
		hop.Close()
	}
}

// Entry is a core with no stack, adapter or counters, raised as the first hop
// of a WireGuard-family session: its one inbound is the door the session's
// datagrams go through, and its dials leave as a session's own do.
type Entry struct {
	core     *Core
	uplink   *binding
	endpoint netip.Addr
	routes   route.Physical
}

// StartEntry raises [config], parsed with the door as its inbound.
func StartEntry(config *Config) (*Entry, error) {
	way, err := entryWay(config, sessionAdapter(), route.PhysicalInterface)
	if err != nil {
		return nil, fmt.Errorf("%w: no route to the first hop: %v", ErrStartFailed, err)
	}
	uplink, err := bindOutgoingTo(way)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	core, err := StartCore(config)
	if err != nil {
		release(uplink)
		return nil, err
	}
	return &Entry{core: core, uplink: uplink, endpoint: config.Endpoint.Unmap(), routes: way.routes}, nil
}

// sessionAdapter is the adapter of an XRay session this entry's rises beside, zero for none.
func sessionAdapter() uint64 {
	adapter, err := route.Find(AdapterName, 0)
	if err != nil {
		return 0
	}
	return adapter.LUID()
}

// entryWay is the way to [config]'s server past the adapter [beside].
func entryWay(
	config *Config, beside uint64, read func(exclude uint64) (route.Physical, error),
) (*dialWay, error) {
	physical, _ := read(beside)
	past := *config
	past.Beside = beside
	index, err := uplinkIndexFor(&past, physical)
	if err != nil {
		return nil, err
	}
	return &dialWay{index: index, routes: physical}, nil
}

// BindSocketToInterface4 moves the entry's next dials to [index], as the
// watcher of the tunnel service that carries it follows the uplink.
func (e *Entry) BindSocketToInterface4(index uint32, blackhole bool) error {
	if e.endpoint.Is4() {
		e.repoint(index, blackhole)
	}
	return nil
}

func (e *Entry) BindSocketToInterface6(index uint32, blackhole bool) error {
	if e.endpoint.Is6() {
		e.repoint(index, blackhole)
	}
	return nil
}

// repoint keeps the dead uplink where nothing else leaves the machine: an
// unpinned dial would loop into the tunnel the entry carries.
func (e *Entry) repoint(index uint32, blackhole bool) {
	if index == 0 && blackhole {
		return
	}
	e.uplink.point(&dialWay{index: index, routes: e.routes})
}

func (e *Entry) Close() {
	e.core.Close()
	release(e.uplink)
}
