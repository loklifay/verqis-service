package tunnel

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"verqis-service/internal/awgtunnel"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis-service/internal/tunnel/xray"

	"verqis.local/netkit/wghop"
)

// sealedEntry is a resolved first hop as the tunnel service raises it: the
// WireGuard hop's own UAPI, or the XRay core's document, and the door between.
// One naming neither is the way straight to the server.
type sealedEntry struct {
	UAPI      string       `json:"uapi,omitempty"`
	Server    netip.Addr   `json:"server,omitzero"`
	Addresses []netip.Addr `json:"addresses,omitempty"`
	MTU       int          `json:"mtu,omitempty"`
	Stay      string       `json:"stay,omitempty"`
	Xray      *sealedXray  `json:"xray,omitempty"`
	Door      *Door        `json:"door,omitempty"`

	// Before is the server this one is reached through.
	Before *sealedEntry `json:"before,omitempty"`
}

// sealedXray is what of a parsed document a core with no stack starts from.
type sealedXray struct {
	Document      []byte     `json:"document"`
	Endpoint      netip.Addr `json:"endpoint"`
	SocksListen   netip.Addr `json:"socksListen"`
	SocksPort     int        `json:"socksPort"`
	SocksUser     string     `json:"socksUser"`
	SocksPassword string     `json:"socksPassword"`
	OutboundTags  []string   `json:"outboundTags"`
	RemoteTags    []string   `json:"remoteTags"`
	InboundTag    string     `json:"inboundTag"`
}

// entryPathOf keeps the sealed entry beside the config, in the directory only
// LocalSystem opens.
func entryPathOf(configPath string) string {
	return strings.TrimSuffix(configPath, ".conf.dpapi") + ".entry.dpapi"
}

// entryMoveTimeout covers an XRay core starting and a WireGuard hop's device.
const entryMoveTimeout = 30 * time.Second

// seal is the resolved entry raised [at] its sizes, nil seals the way straight.
func (e *Entry) seal(at hopSizes) ([]byte, error) {
	if e == nil {
		return json.Marshal(sealedEntry{})
	}
	sealed, err := e.sealed(at)
	if err != nil {
		return nil, err
	}
	return json.Marshal(sealed)
}

func (e *Entry) sealed(at hopSizes) (*sealedEntry, error) {
	sealed := &sealedEntry{Door: e.door}
	if e.before != nil {
		before, err := e.before.sealed(at.before())
		if err != nil {
			return nil, err
		}
		sealed.Before = before
	}
	switch {
	case e.wireGuard != nil:
		uapi, err := e.wireGuard.ToUAPI()
		if err != nil {
			return nil, fmt.Errorf("%w: the first hop: the server address could not be resolved", ErrStartFailed)
		}
		sealed.UAPI = uapi
		sealed.Server = endpointOf(e.wireGuard).Addr()
		sealed.Addresses = interfaceAddressesOf(e.wireGuard)
		sealed.MTU = at[0]
		sealed.Stay = e.packedStay
	case e.xrayConfig != nil:
		config := e.xrayConfig
		sealed.Xray = &sealedXray{
			Document:      config.Document,
			Endpoint:      config.Endpoint,
			SocksListen:   config.SocksListen,
			SocksPort:     config.SocksPort,
			SocksUser:     config.SocksUser,
			SocksPassword: config.SocksPassword,
			OutboundTags:  config.OutboundTags,
			RemoteTags:    config.RemoteTags,
			InboundTag:    config.InboundTag,
		}
	default:
		return nil, fmt.Errorf("%w: the first hop was not resolved", ErrStartFailed)
	}
	return sealed, nil
}

// moveEntry asks the running tunnel service to carry its device on the entry
// now sealed beside its config.
func moveEntry() error { return askTunnelService(awgtunnel.EntryOperation, entryMoveTimeout) }

// askTunnelService has the running tunnel service perform one of the
// operations it answers itself.
func askTunnelService(operation string, within time.Duration) error {
	connection, err := dialUAPI()
	if err != nil {
		return err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(within)); err != nil {
		return err
	}
	if _, err := io.WriteString(connection, operation+"\n"); err != nil {
		return err
	}
	answer, err := bufio.NewReader(connection).ReadString('\n')
	if err != nil {
		return err
	}
	if answer != "errno=0\n" {
		return fmt.Errorf("%w: the tunnel service answered %q", ErrStartFailed, strings.TrimSpace(answer))
	}
	return nil
}

func readSealed(path string) (sealedEntry, error) {
	raw := newConfigStore(path).Load()
	if raw == nil {
		return sealedEntry{}, fmt.Errorf("%w: the first hop could not be read", ErrStartFailed)
	}
	var sealed sealedEntry
	if err := json.Unmarshal(raw, &sealed); err != nil {
		return sealedEntry{}, fmt.Errorf("%w: the first hop: %v", ErrInvalidConfig, err)
	}
	return sealed, nil
}

// EntryCarrier carries the tunnel service's device on the first hop sealed
// beside [configPath], read now while the service still holds its privileges,
// or straight where the session was [entered] through none.
func EntryCarrier(configPath string, entered bool) (awgtunnel.Carrier, error) {
	path := entryPathOf(configPath)
	var sealed sealedEntry
	if entered {
		var err error
		if sealed, err = readSealed(path); err != nil {
			return nil, err
		}
	}
	return func(logger *device.Logger) (awgtunnel.Carriage, error) {
		raised, err := sealed.raise(logger, 0)
		if err != nil {
			return awgtunnel.Carriage{}, err
		}
		carried := &carriedEntry{
			bind:   newSwitchBind(raised.Bind),
			pin:    newSwitchPin(raised.Pin),
			stop:   raised.Stop,
			port:   raised.Port,
			path:   path,
			logger: logger,
			chain:  raised.servers,
		}
		return awgtunnel.Carriage{
			Bind: carried.bind, Pin: carried.pin, Stop: carried.close, Move: carried.move, Port: carried.newPort,
			Wrap: carried.wrap,
		}, nil
	}, nil
}

// carriedEntry is the hop a tunnel service's device is on, and how it moves.
type carriedEntry struct {
	mutex  sync.Mutex
	bind   *switchBind
	pin    *switchPin
	stop   func()
	port   func(dev *device.Device) error
	path   string
	logger *device.Logger

	// fork takes out what leaves from one of [chain], nil before the adapter is wrapped.
	fork  *wghop.Fork
	chain []*wghop.Outer
}

func (c *carriedEntry) wrap(adapter tun.Device) tun.Device {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.fork = wghop.NewFork(adapter)
	c.fork.Follow(c.chain)
	return c.fork
}

// move raises the sealed entry beside the running one, pinned where the
// watcher last pinned, and closes the running one once the device reopened.
func (c *carriedEntry) move(dev *device.Device) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	sealed, err := readSealed(c.path)
	if err != nil {
		return err
	}
	raised, err := sealed.raise(c.logger, c.pin.indexFor(sealed.server()))
	if err != nil {
		return err
	}
	pinBack, err := c.pin.swap(raised.Pin, sealed.server())
	if err != nil {
		raised.Stop()
		return err
	}
	runningBind := c.bind.swap(raised.Bind)
	if err := dev.BindUpdate(); err != nil {
		c.bind.swap(runningBind)
		pinBack()
		if again := dev.BindUpdate(); again != nil {
			c.logger.Errorf("The device could not go back to its first hop: %v", again)
		}
		raised.Stop()
		return err
	}
	c.chain = raised.servers
	if c.fork != nil {
		c.fork.Follow(c.chain)
	}
	c.stop()
	c.stop, c.port = raised.Stop, raised.Port
	return nil
}

// newPort reopens the sockets of the hop that leaves the machine, the device's
// own when it goes straight.
func (c *carriedEntry) newPort(dev *device.Device) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.port != nil {
		return c.port(dev)
	}
	return awgtunnel.NewPort(dev)
}

func (c *carriedEntry) close() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.stop()
}

func (s sealedEntry) straight() bool { return s.UAPI == "" && s.Xray == nil }

func (s sealedEntry) server() netip.Addr {
	if s.Before != nil {
		return s.Before.server()
	}
	if s.Xray != nil {
		return s.Xray.Endpoint
	}
	return s.Server
}

// raisedChain is a chain that is up, and the WireGuard servers of it, the first
// to be reached first.
type raisedChain struct {
	awgtunnel.Carriage
	servers []*wghop.Outer
}

// raise starts the chain on sockets the tunnel service's watcher pins to the
// uplink. A WireGuard server that leaves the machine is pinned from its first
// handshake, since unpinned under the tunnel's routes it would loop.
func (s sealedEntry) raise(logger *device.Logger, uplink uint32) (raisedChain, error) {
	if s.straight() {
		bind := newUplinkBind(defaultBind(), 0, netip.Addr{})
		return raisedChain{Carriage: awgtunnel.Carriage{Bind: bind, Pin: bind, Stop: func() {}}}, nil
	}
	if s.Before == nil {
		return s.raiseOnUplink(logger, uplink)
	}
	below, err := s.Before.raise(logger, uplink)
	if err != nil {
		return raisedChain{}, err
	}
	raised, err := s.raiseInside(logger, below.Bind)
	if err != nil {
		below.Stop()
		return raisedChain{}, err
	}
	stop := raised.Stop
	raised.Stop = func() {
		stop()
		below.Stop()
	}
	raised.Pin, raised.Port = below.Pin, below.Port
	raised.servers = append(slices.Clone(below.servers), raised.servers...)
	return raised, nil
}

// raiseInside starts the server on [bind] of the one before it. A core dials
// the door of that one instead.
func (s sealedEntry) raiseInside(logger *device.Logger, bind conn.Bind) (raisedChain, error) {
	if s.Xray != nil {
		return s.raiseOnUplink(logger, 0)
	}
	return s.raiseDevice(logger, bind)
}

func (s sealedEntry) raiseDevice(logger *device.Logger, bind conn.Bind) (raisedChain, error) {
	stay, err := wghop.ParseStay(s.Stay)
	if err != nil {
		return raisedChain{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	outer, err := startOuter(wghop.Hop{
		Configuration: s.UAPI, Addresses: s.Addresses, MTU: s.MTU, Stay: stay,
	}, bind, logger)
	if err != nil {
		return raisedChain{}, err
	}
	closeDoor, err := openDoor(outer, s.Door)
	if err != nil {
		outer.Close()
		return raisedChain{}, err
	}
	return raisedChain{servers: []*wghop.Outer{outer}, Carriage: awgtunnel.Carriage{
		Bind: outer.Bind(),
		Stop: func() {
			closeDoor()
			outer.Close()
		},
		Port: func(*device.Device) error { return awgtunnel.NewPort(outer.Device()) },
	}}, nil
}

func (s sealedEntry) raiseOnUplink(logger *device.Logger, uplink uint32) (raisedChain, error) {
	if s.Xray != nil {
		if s.Door == nil {
			return raisedChain{}, fmt.Errorf("%w: an XRay first hop names no door", ErrInvalidConfig)
		}
		entry, err := xray.StartEntry(&xray.Config{
			Document:      s.Xray.Document,
			Endpoint:      s.Xray.Endpoint,
			SocksListen:   s.Xray.SocksListen,
			SocksPort:     s.Xray.SocksPort,
			SocksUser:     s.Xray.SocksUser,
			SocksPassword: s.Xray.SocksPassword,
			OutboundTags:  s.Xray.OutboundTags,
			RemoteTags:    s.Xray.RemoteTags,
			InboundTag:    s.Xray.InboundTag,
		})
		if err != nil {
			return raisedChain{}, fmt.Errorf("%w: %v", ErrStartFailed, err)
		}
		return raisedChain{Carriage: awgtunnel.Carriage{
			Bind: wghop.NewSocksBind(s.Door.address(), s.Door.User, s.Door.Password),
			Pin:  entry,
			Stop: entry.Close,
			Port: func(*device.Device) error { return errNoOwnPort },
		}}, nil
	}
	if uplink == 0 {
		found, err := route.InterfaceIndexFor(s.Server)
		if err != nil {
			return raisedChain{}, fmt.Errorf("%w: no route to the first hop: %v", ErrStartFailed, err)
		}
		uplink = found
	}
	bind := newUplinkBind(defaultBind(), uplink, s.Server)
	carriage, err := s.raiseDevice(logger, bind)
	carriage.Pin = bind
	return carriage, err
}

// switchPin is where the watcher pins whichever hop carries the device. A new
// hop is pinned at once where the last one was.
type switchPin struct {
	mutex sync.Mutex
	pin   conn.BindSocketToInterface
	v4    *pinning
	v6    *pinning
}

func newSwitchPin(pin conn.BindSocketToInterface) *switchPin { return &switchPin{pin: pin} }

func (p *switchPin) BindSocketToInterface4(index uint32, blackhole bool) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.v4 = &pinning{index: index, blackhole: blackhole}
	return p.pin.BindSocketToInterface4(index, blackhole)
}

func (p *switchPin) BindSocketToInterface6(index uint32, blackhole bool) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.v6 = &pinning{index: index, blackhole: blackhole}
	return p.pin.BindSocketToInterface6(index, blackhole)
}

// swap has the watcher pin [next], whose server is [server], and answers how to
// go back. The running hop stays where the server's family would not be pinned,
// a refusal of the other one is logged.
func (p *switchPin) swap(next conn.BindSocketToInterface, server netip.Addr) (back func(), err error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	err4, err6 := p.pinLocked(next)
	server = server.Unmap()
	if server.Is6() {
		err4 = tolerated(err4)
	} else if server.Is4() {
		err6 = tolerated(err6)
	}
	if err := errors.Join(err4, err6); err != nil {
		return nil, err
	}
	running := p.pin
	p.pin = next
	return func() {
		p.mutex.Lock()
		defer p.mutex.Unlock()
		p.pin = running
		if err := errors.Join(p.pinLocked(running)); err != nil {
			logging.Printf("The first hop gone back to was not pinned again: %v", err)
		}
	}, nil
}

func (p *switchPin) pinLocked(hop conn.BindSocketToInterface) (err4, err6 error) {
	if p.v4 != nil {
		err4 = hop.BindSocketToInterface4(p.v4.index, p.v4.blackhole)
	}
	if p.v6 != nil {
		err6 = hop.BindSocketToInterface6(p.v6.index, p.v6.blackhole)
	}
	return err4, err6
}

func tolerated(refusal error) error {
	if refusal != nil {
		logging.Printf("A first hop was not pinned in the family its server does not use: %v", refusal)
	}
	return nil
}

// indexFor is where the watcher last pinned [server]'s family, zero before any pin.
func (p *switchPin) indexFor(server netip.Addr) uint32 {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	pinned := p.v4
	if server.Is6() && !server.Is4In6() {
		pinned = p.v6
	}
	if pinned == nil {
		return 0
	}
	return pinned.index
}
