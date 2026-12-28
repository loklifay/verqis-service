package awgtunnel

import (
	"errors"
	"log"
	"net/netip"
	"slices"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
)

// sizer keeps one size for the adapter. Packets of both families travel over
// the family of the peers' endpoints, so that family's uplink sizes them both.
// Each default-route monitor reports only its own family's uplink.
type sizer struct {
	// lay sets one family's size on the adapter, force the adapter's own.
	lay   func(family winipcfg.AddressFamily, size uint32) error
	force func(size int)

	mutex sync.Mutex
	// auto is a config that names no MTU of its own.
	auto    bool
	outside outside
	uplinks map[winipcfg.AddressFamily]uint32
	// applied is the size both families hold, zero while that is unknown.
	applied uint32
}

func newSizer(tun *tun.NativeTun, conf *conf.Config) *sizer {
	s := &sizer{
		lay:     func(family winipcfg.AddressFamily, size uint32) error { return layFamily(tun, family, size) },
		force:   tun.ForceMTU,
		uplinks: map[winipcfg.AddressFamily]uint32{},
	}
	s.followLocked(conf)
	return s
}

// follow takes another config of the same adapter: its peers may stand in the
// other family, or it may name a size of its own.
func (s *sizer) follow(conf *conf.Config) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.followLocked(conf)
	return s.applyLocked()
}

func (s *sizer) followLocked(conf *conf.Config) {
	s.auto = conf.Interface.MTU == 0
	s.outside = outsideOf(conf)
	s.applied = 0
}

// uplink is what [family]'s monitor found under the tunnel, zero for no way out.
func (s *sizer) uplink(family winipcfg.AddressFamily, mtu uint32) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.uplinks[family] = mtu
	return s.applyLocked()
}

// family lays the size on a family set up after it was chosen.
func (s *sizer) family(family winipcfg.AddressFamily) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if !s.auto || s.applied == 0 {
		return nil
	}
	return s.setFamily(family, s.applied)
}

func (s *sizer) applyLocked() error {
	if !s.auto {
		return nil
	}
	size := s.outside.sharedMTU(s.uplinks)
	if size == 0 || size == s.applied {
		return nil
	}
	s.applied = 0
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if err := s.setFamily(family, size); err != nil {
			return err
		}
	}
	s.force(int(size))
	s.applied = size
	log.Printf("The tunnel is sized %d for both families", size)
	return nil
}

// setFamily skips a family the adapter does not carry yet: [sizer.family]
// lays it when it comes. Any other failure is the caller's to try again, since
// the size it leaves unapplied is asked for again only then.
func (s *sizer) setFamily(family winipcfg.AddressFamily, size uint32) error {
	if err := s.lay(family, size); err != nil && !absent(err) {
		return err
	}
	return nil
}

func layFamily(tun *tun.NativeTun, family winipcfg.AddressFamily, size uint32) error {
	ipif, err := winipcfg.LUID(tun.LUID()).IPInterface(family)
	if err != nil {
		return err
	}
	ipif.NLMTU = size
	return ipif.Set()
}

// absent is a row Windows has no entry for, as against one it failed to read.
func absent(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

// outside is what of a config decides its packets' size past the tunnel.
type outside struct {
	// servers is one address per family the peers are reached over, empty for a peer known only by name.
	servers map[winipcfg.AddressFamily]netip.Addr
	junk    uint16
	ipv6    bool
}

// sharedMTU sizes the tunnel by the uplink that leaves the least among the families the
// peers are reached over. With none of them heard it goes by every uplink heard, and
// takes the server for an IPv6 one. Zero when nothing is heard.
func (o outside) sharedMTU(uplinks map[winipcfg.AddressFamily]uint32) uint32 {
	smallest := 0
	take := func(uplink uint32, server netip.Addr) {
		if uplink == 0 {
			return
		}
		size := SessionMTU(int(uplink), PacketCost(server, o.junk), o.ipv6)
		if smallest == 0 || size < smallest {
			smallest = size
		}
	}
	for family, server := range o.servers {
		take(uplinks[family], server)
	}
	if smallest == 0 {
		for _, uplink := range uplinks {
			take(uplink, netip.Addr{})
		}
	}
	return uint32(smallest)
}

func outsideOf(config *conf.Config) outside {
	return outside{
		servers: serversByFamily(config.Peers),
		junk:    config.Interface.TransportPacketJunkSize,
		ipv6: slices.ContainsFunc(config.Interface.Addresses, func(address conf.IPCidr) bool {
			return address.Bits() == 128
		}),
	}
}

func serversByFamily(peers []conf.Peer) map[winipcfg.AddressFamily]netip.Addr {
	servers := map[winipcfg.AddressFamily]netip.Addr{}
	for _, peer := range peers {
		address, err := netip.ParseAddr(peer.Endpoint.Host)
		if err != nil {
			return nil
		}
		family := winipcfg.AddressFamily(windows.AF_INET6)
		if address.Unmap().Is4() {
			family = windows.AF_INET
		}
		servers[family] = address
	}
	return servers
}
