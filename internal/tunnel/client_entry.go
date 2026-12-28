package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"verqis-service/internal/awgtunnel"
	"verqis-service/internal/jsondoc"
	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"

	"verqis.local/netkit/wghop"
)

// maxEntries is how many servers a chain holds before the session's own.
const maxEntries = 3

// Entry is a server of a chain the client built, the one a session runs inside:
// a WireGuard-family session in the same shape as one of its own, or an XRay
// document. Across families the two engines meet at a loopback SOCKS5 [Door].
type Entry struct {
	// before is the server this one is itself reached through, nil for the first.
	before *Entry

	wireGuard *wgConfig
	xray      []byte
	door      *Door

	// stay is the addresses that leave from this server instead of going on.
	stay wghop.Stay

	// packedStay is the client's list of them as it came.
	packedStay string

	// block is the client's `clientEntry` as it came, compared by [sameEntry].
	block []byte

	// xrayConfig is [xray] once its server's name is resolved.
	xrayConfig *xray.Config
}

// Door is the loopback port the client named for a chain across families.
type Door struct {
	Port     uint16
	User     string
	Password string
}

func (d Door) address() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), d.Port)
}

// EntryFrom reads `clientEntry`, nil where the session goes straight to its server.
func EntryFrom(raw []byte) (*Entry, error) {
	document, ok := jsondoc.Decode(raw)
	if !ok {
		return nil, nil
	}
	return entryOf(document)
}

func entryOf(document map[string]any) (*Entry, error) {
	return chainOf(document, maxEntries)
}

func chainOf(document map[string]any, left int) (*Entry, error) {
	block, ok := document["clientEntry"].(map[string]any)
	if !ok {
		return nil, nil
	}
	if left == 0 {
		return nil, fmt.Errorf("%w: a chain of more than %d servers", ErrInvalidConfig, maxEntries+1)
	}
	before, err := chainOf(block, left-1)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("%w: the first hop: %v", ErrInvalidConfig, err)
	}
	door, err := doorOf(block)
	if err != nil {
		return nil, err
	}
	if jsondoc.Text(block["protocol"]) == "xray" {
		if door == nil {
			return nil, fmt.Errorf("%w: an XRay first hop names no door", ErrInvalidConfig)
		}
		if before != nil && (before.wireGuard == nil || before.door == nil) {
			return nil, fmt.Errorf("%w: an XRay server of a chain is reached through a WireGuard one behind a door", ErrInvalidConfig)
		}
		return &Entry{before: before, xray: encoded, door: door, block: encoded}, nil
	}
	config, err := wgConfigOf(block)
	if err != nil {
		return nil, fmt.Errorf("%w: the first hop", ErrInvalidConfig)
	}
	packed := jsondoc.Text(block["stayRanges"])
	stay, err := wghop.ParseStay(packed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return &Entry{
		before: before, wireGuard: config, door: door, stay: stay, packedStay: packed, block: encoded,
	}, nil
}

// entryBlockOf is the first hop [raw] names, as [sameEntry] tells it, nil if none.
func entryBlockOf(raw []byte) []byte {
	entry, err := EntryFrom(raw)
	if err != nil || entry == nil {
		return nil
	}
	return entry.block
}

// sameEntry answers whether a session through [next] keeps the hop [running]
// was raised on. A session going straight keeps none.
func sameEntry(running, next *Entry) bool {
	if running == nil || next == nil {
		return running == next
	}
	return bytes.Equal(running.block, next.block)
}

// server is the address the entry's sockets leave the machine for, once
// resolved, zero for a session going straight.
func (e *Entry) server() netip.Addr {
	if e == nil {
		return netip.Addr{}
	}
	if e.before != nil {
		return e.before.server()
	}
	if e.wireGuard != nil {
		return endpointOf(e.wireGuard).Addr()
	}
	if e.xrayConfig != nil {
		return e.xrayConfig.Endpoint
	}
	return netip.Addr{}
}

func doorOf(block map[string]any) (*Door, error) {
	named, ok := block["door"]
	if !ok {
		return nil, nil
	}
	fields, _ := named.(map[string]any)
	port, err := strconv.ParseUint(jsondoc.Text(fields["port"]), 10, 16)
	door := &Door{Port: uint16(port), User: jsondoc.Text(fields["user"]), Password: jsondoc.Text(fields["password"])}
	if err != nil || port == 0 || door.User == "" || door.Password == "" {
		return nil, fmt.Errorf("%w: the door of the first hop", ErrInvalidConfig)
	}
	return door, nil
}

// resolve turns the entry's server name into an address ahead of the start,
// asking [named] encrypted resolvers first.
func (e *Entry) resolve(ctx context.Context, named []string) error {
	if e.before != nil {
		if err := e.before.resolve(ctx, named); err != nil {
			return err
		}
	}
	if e.wireGuard != nil {
		return resolvePeers(ctx, e.wireGuard, named)
	}
	config, err := parseXray(ctx, e.xray, xray.Params{
		ThroughEntry: e.before != nil,
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return route.ResolveServer(ctx, host, named)
		},
		Inbound: &xray.Inbound{
			Listen:   e.door.address().Addr(),
			Port:     int(e.door.Port),
			User:     e.door.User,
			Password: e.door.Password,
		},
	}, serverPause)
	if err != nil {
		return err
	}
	if e.before != nil {
		// What leaves the machine goes to the first server, and the core pins to its route.
		config.Endpoint = e.before.server()
	}
	e.xrayConfig = config
	return nil
}

// defaultBind is the sockets an engine leaves the machine by, replaced by tests.
var defaultBind = conn.NewDefaultBind

// raisedEntry is a first hop that is up: the bind the session's own device
// sends through and how the hop ends.
type raisedEntry struct {
	bind  conn.Bind
	close func()

	// servers are the WireGuard ones of the chain, the first to be reached first.
	servers []*wghop.Outer

	// port reopens the sockets that leave the machine, nil for the engine's own.
	port func() error
}

// errNoOwnPort is a first hop through an XRay core, whose connections are the core's.
var errNoOwnPort = errors.New("the first hop holds no socket of its own")

// raise starts a resolved entry and every server before it, the first on
// [bind], the sockets that leave the machine: a WireGuard-family one as a device
// of its size [at], or a core whose door the session's datagrams go through.
func (e *Entry) raise(uapiPrefix string, bind conn.Bind, logger *device.Logger, at hopSizes) (raisedEntry, error) {
	below := raisedEntry{bind: bind, close: func() {}}
	if e.before != nil {
		var err error
		if below, err = e.before.raise(uapiPrefix, bind, logger, at.before()); err != nil {
			return raisedEntry{}, err
		}
		uapiPrefix = ""
	}
	raised, err := e.raiseOn(below, uapiPrefix, logger, at[0])
	if err != nil {
		below.close()
		return raisedEntry{}, err
	}
	return raised, nil
}

func (e *Entry) raiseOn(below raisedEntry, uapiPrefix string, logger *device.Logger, mtu int) (raisedEntry, error) {
	port := below.port
	if e.wireGuard != nil {
		outer, err := startEntry(e.wireGuard, e.stay, uapiPrefix, below.bind, logger, mtu)
		if err != nil {
			return raisedEntry{}, err
		}
		if port == nil {
			port = func() error { return awgtunnel.NewPort(outer.Device()) }
		}
		closeDoor, err := openDoor(outer, e.door)
		if err != nil {
			outer.Close()
			return raisedEntry{}, err
		}
		return raisedEntry{
			bind: outer.Bind(), port: port, servers: append(slices.Clone(below.servers), outer),
			close: func() {
				closeDoor()
				outer.Close()
				below.close()
			},
		}, nil
	}
	if e.xrayConfig == nil {
		return raisedEntry{}, fmt.Errorf("%w: the first hop was not resolved", ErrStartFailed)
	}
	core, err := xray.StartEntry(e.xrayConfig)
	if err != nil {
		return raisedEntry{}, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	if port == nil {
		port = func() error { return errNoOwnPort }
	}
	return raisedEntry{
		bind:    wghop.NewSocksBind(e.door.address(), e.door.User, e.door.Password),
		port:    port,
		servers: below.servers,
		close: func() {
			core.Close()
			below.close()
		},
	}, nil
}

// openDoor lets another engine through [outer], a nil [door] opens nothing.
func openDoor(outer *wghop.Outer, door *Door) (func(), error) {
	if door == nil {
		return func() {}, nil
	}
	opened, err := outer.OpenPort(door.Port, door.User, door.Password, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	return opened.Close, nil
}

// hopFor is the servers an XRay session goes through first: WireGuard-family
// ones, the last behind the door the core dials through. Nil goes straight.
func (e *Entry) hopFor() (func(physical route.Physical) (xray.Hop, error), error) {
	if e == nil {
		return nil, nil
	}
	if e.wireGuard == nil || e.door == nil {
		return nil, fmt.Errorf("%w: an XRay session takes a WireGuard first hop behind a door", ErrInvalidConfig)
	}
	for before := e.before; before != nil; before = before.before {
		if before.wireGuard == nil {
			return nil, fmt.Errorf("%w: a chain of two XRay cores", ErrInvalidConfig)
		}
	}
	return func(physical route.Physical) (xray.Hop, error) {
		server := e.server()
		bind := newUplinkBind(defaultBind(), uplinkTowards(physical, server), server)
		logger := device.NewLogger(device.LogLevelError, "hop: ")
		raised, err := e.raise(uplinkPrefix(), bind, logger, streamSizes(e, uplinkOf(physical)))
		if err != nil {
			return nil, err
		}
		return &wireGuardHop{raised: raised, bind: bind, server: server}, nil
	}, nil
}

// xrayHopFrom reads and resolves the first hop of an XRay session, as the
// session's own server was resolved a moment before.
func xrayHopFrom(ctx context.Context, raw []byte) (func(physical route.Physical) (xray.Hop, error), error) {
	document, _ := jsondoc.Decode(raw)
	entry, err := entryOf(document)
	if err != nil || entry == nil {
		return nil, err
	}
	hop, err := entry.hopFor()
	if err != nil {
		return nil, err
	}
	if err := entry.resolve(ctx, serverResolversOf(document)); err != nil {
		return nil, fmt.Errorf("%w: the first hop", ErrServerUnresolved)
	}
	return hop, nil
}

type wireGuardHop struct {
	raised raisedEntry
	bind   *uplinkBind
	server netip.Addr
}

func (h *wireGuardHop) Rebind(physical route.Physical) error {
	return h.bind.Rebind(uplinkTowards(physical, h.server))
}

// uplinkTowards is the interface a hop's sockets leave by: the way to its own
// server, whose family need not be that of the server behind it, else the one the
// machine has. Zero, as in the proxy mode, pins nothing.
func uplinkTowards(physical route.Physical, server netip.Addr) uint32 {
	if way, found := physical.UplinkFor(server); found {
		return way.Index
	}
	return physical.Interface().Index
}

func (h *wireGuardHop) Close() { h.raised.close() }

// startEntry raises the first hop on [bind], the sockets that leave the machine.
func startEntry(entry *wgConfig, stay wghop.Stay, uapiPrefix string, bind conn.Bind, logger *device.Logger, mtu int) (*wghop.Outer, error) {
	uapi, err := entry.ToUAPI()
	if err != nil {
		return nil, fmt.Errorf("%w: the first hop: the server address could not be resolved", ErrStartFailed)
	}
	return startOuter(wghop.Hop{
		Configuration: uapiPrefix + uapi, Addresses: interfaceAddressesOf(entry), MTU: mtu, Stay: stay,
	}, bind, logger)
}

func interfaceAddressesOf(config *wgConfig) []netip.Addr {
	addresses := make([]netip.Addr, 0, len(config.Interface.Addresses))
	for _, address := range config.Interface.Addresses {
		if parsed, ok := netip.AddrFromSlice(address.IP); ok {
			addresses = append(addresses, parsed.Unmap())
		}
	}
	return addresses
}

func resolversOf(config *wgConfig) []netip.Addr {
	resolvers := make([]netip.Addr, 0, len(config.Interface.DNS))
	for _, resolver := range config.Interface.DNS {
		if parsed, ok := netip.AddrFromSlice(resolver); ok {
			resolvers = append(resolvers, parsed.Unmap())
		}
	}
	return resolvers
}

func startOuter(hop wghop.Hop, bind conn.Bind, logger *device.Logger) (*wghop.Outer, error) {
	outer, err := wghop.StartOuter(hop, bind, logger)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	return outer, nil
}
