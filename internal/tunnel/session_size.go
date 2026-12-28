package tunnel

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"

	"verqis-service/internal/awgtunnel"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
)

// uplinkMTU is [route.UplinkMTU], replaced by tests.
var uplinkMTU = route.UplinkMTU

// errUplinkUnread is a session sized without its uplink, which would not read.
var errUplinkUnread = errors.New("the uplink's size could not be read")

// withMTU is [config] naming [mtu], zero for one sized by the uplink.
func withMTU(config *wgConfig, mtu uint16) *wgConfig {
	sized := *config
	sized.Interface.MTU = mtu
	return &sized
}

// hopSizes are the servers of a chain from the one the session runs inside
// towards the machine, zero for an XRay one and past the first.
type hopSizes [maxEntries]int

// before is the sizes as the next server towards the machine counts them.
func (s hopSizes) before() hopSizes {
	var rest hopSizes
	copy(rest[:], s[1:])
	return rest
}

// sizes are what a session and the servers it runs inside are raised at. Each
// packet of the session travels whole inside one of a WireGuard server's.
type sizes struct {
	session int
	hops    hopSizes
}

// sizesOf fits a session on [config] through [entry] to the uplink, leaving out our
// adapter [exclude], and is not [measured] where that would not read. A server that
// names no size grows past the uplink's where IPv6 inside needs it to.
func sizesOf(config *wgConfig, entry *Entry, exclude uint64) (fitted sizes, measured bool) {
	size, measured := sizeOf(config, entry, exclude)
	fitted.session = size
	nested, beneath := nestedIn(entry)
	if beneath != nil && beneath.before != nil {
		// The servers before a core carry its stream, whatever runs inside that.
		under := streamSizes(beneath.before, func(server netip.Addr) (int, error) { return uplinkMTU(server, exclude) })
		copy(fitted.hops[len(nested)+1:], under[:])
	}
	if len(nested) == 0 {
		return fitted, measured
	}

	outer := size
	for index := len(nested) - 1; index >= 0; index-- {
		if index < len(nested)-1 {
			outer = min(size, awgtunnel.SessionMTU(outer, costOf(nested[index]), false))
		}
		outer = cmp.Or(int(nested[index].Interface.MTU), outer)
		fitted.hops[index] = outer
	}
	fitted.session = min(size, awgtunnel.SessionMTU(outer, costOf(config), carriesIPv6(config)))

	needed := fitted.session + costOf(config)
	for index, hop := range nested {
		if hop.Interface.MTU == 0 {
			fitted.hops[index] = max(fitted.hops[index], needed)
		}
		needed = fitted.hops[index] + costOf(hop)
	}
	return fitted, measured
}

// nestedIn is the WireGuard servers from [entry] towards the machine, and the
// core they run through, nil where the last of them leaves the machine.
func nestedIn(entry *Entry) (nested []*wgConfig, beneath *Entry) {
	for ; entry != nil; entry = entry.before {
		if entry.wireGuard == nil {
			return nested, entry
		}
		nested = append(nested, entry.wireGuard)
	}
	return nested, nil
}

func costOf(config *wgConfig) int { return packetCost(config, endpointOf(config).Addr()) }

// sizeOf is the size the config names, or what the uplink towards the first
// server leaves of the packets that leave the machine.
func sizeOf(config *wgConfig, entry *Entry, exclude uint64) (size int, measured bool) {
	if config.Interface.MTU != 0 {
		return int(config.Interface.MTU), true
	}
	towards := entry.server()
	if !towards.IsValid() {
		towards = endpointOf(config).Addr()
	}
	// Through a core they are a stream, and the cost is a reserve.
	cost := awgtunnel.PacketCost(netip.Addr{}, 0)
	if nested, beneath := nestedIn(entry); beneath == nil {
		cost = packetCost(append([]*wgConfig{config}, nested...)[len(nested)], towards)
	}
	uplink, err := uplinkMTU(towards, exclude)
	return fitUplink(uplink, err, cost, carriesIPv6(config))
}

func fitUplink(uplink int, unread error, cost int, ipv6 bool) (size int, measured bool) {
	if unread != nil {
		logging.Printf("the uplink's size is unknown, the tunnel takes %d: %v", awgtunnel.ServerMTU, unread)
		return awgtunnel.ServerMTU, false
	}
	return awgtunnel.SessionMTU(uplink, cost, ipv6), true
}

func packetCost(config *wgConfig, server netip.Addr) int {
	return awgtunnel.PacketCost(server, config.Interface.TransportPacketJunkSize)
}

func carriesIPv6(config *wgConfig) bool {
	return slices.ContainsFunc(interfaceAddressesOf(config), netip.Addr.Is6)
}

// streamSizes are the sizes of the WireGuard servers from [entry] towards the
// machine under a core: a stream fits any, so only their own packets count.
func streamSizes(entry *Entry, uplink func(server netip.Addr) (int, error)) (at hopSizes) {
	nested, _ := nestedIn(entry)
	size := 0
	for index := len(nested) - 1; index >= 0; index-- {
		hop := nested[index]
		switch {
		case hop.Interface.MTU != 0:
			size = int(hop.Interface.MTU)
		case index == len(nested)-1:
			server := endpointOf(hop).Addr()
			read, err := uplink(server)
			size, _ = fitUplink(read, err, packetCost(hop, server), carriesIPv6(hop))
		default:
			size = awgtunnel.SessionMTU(size, costOf(hop), false)
		}
		at[index] = size
	}
	return at
}

// uplinkOf reads the size towards a server past our own adapter. [physical] is
// empty in the proxy mode, which has none to look past.
func uplinkOf(physical route.Physical) func(server netip.Addr) (int, error) {
	return func(server netip.Addr) (int, error) {
		if way, found := physical.UplinkFor(server); found {
			return way.MTU()
		}
		return uplinkMTU(server, 0)
	}
}
