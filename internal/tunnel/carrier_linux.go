package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"

	"verqis-service/internal/awgtunnel"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
	"verqis-service/internal/wgconf"

	"verqis.local/netkit/wghop"
)

// engineCarrier raises AmneziaWG inside this process on a TUN device, as the
// proxy mode raises it on a userspace stack. Its own sockets carry the route
// mark, so the handshake keeps to the main table whatever the tunnel's covers.
type engineCarrier struct {
	mutex   sync.Mutex
	config  *wgConfig
	entry   *Entry
	engine  *device.Device
	hop     func()
	hopPort func() error
	uapi    net.Listener
	adapter *route.Adapter

	// hopBind is what the engine is carried on, sizes what it and the hop were raised at.
	hopBind *switchBind
	sizes   sizes
	// guessed is a session sized while its uplink would not read.
	guessed bool

	// fork takes out of the session what leaves from one of [servers].
	fork    *wghop.Fork
	servers []*wghop.Outer
}

func newCarrier(string) (carrier, error) { return &engineCarrier{}, nil }

func (e *engineCarrier) prepare(config *wgConfig, entry *Entry) error {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.config = config
	e.entry = entry
	return nil
}

func (e *engineCarrier) resolve(ctx context.Context, named []string) error {
	e.mutex.Lock()
	config, entry := e.config, e.entry
	e.mutex.Unlock()
	if config == nil {
		return ErrStartFailed
	}
	return resolveSession(ctx, config, entry, named)
}

func (e *engineCarrier) create() error {
	e.mutex.Lock()
	config, entry := e.config, e.entry
	e.mutex.Unlock()
	if config == nil {
		return ErrStartFailed
	}

	fitted, measured := e.sizesFor(config, entry)
	logger := device.NewLogger(device.LogLevelError, "awg: ")
	raised, err := raiseHop(entry, logger, fitted.hops)
	if err != nil {
		return err
	}
	hopBind := newSwitchBind(raised.bind)
	var bind conn.Bind = hopBind
	closeOuter := raised.close
	carried, err := tun.CreateTUN(Name, fitted.session)
	if err != nil {
		closeOuter()
		return fmt.Errorf("%w: %v", ErrAdapterFailed, err)
	}
	uapi, err := config.ToUAPI()
	if err != nil {
		_ = carried.Close()
		closeOuter()
		return fmt.Errorf("%w: the server address could not be resolved", ErrStartFailed)
	}
	fork := wghop.NewFork(carried)
	fork.Follow(raised.servers)
	engine := device.NewDevice(fork, bind, logger)
	if err := engine.IpcSet(fmt.Sprintf("fwmark=%d\n", route.Mark) + uapi); err != nil {
		engine.Close()
		closeOuter()
		return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if err := engine.Up(); err != nil {
		engine.Close()
		closeOuter()
		return fmt.Errorf("%w: %v", ErrStartFailed, err)
	}

	listener, err := listenUAPI(engine, e.newPort)
	if err != nil {
		engine.Close()
		closeOuter()
		return fmt.Errorf("%w: the UAPI socket: %v", ErrStartFailed, err)
	}

	adapter, err := route.Find(Name, time.Second)
	if err == nil {
		err = adapter.Apply(planOf(config))
	}
	if err != nil {
		_ = listener.Close()
		engine.Close()
		closeOuter()
		if adapter != nil {
			adapter.Clear()
		}
		if errors.Is(err, route.ErrTablesTaken) {
			return fmt.Errorf("%w: %v", ErrRoutingConflict, err)
		}
		return fmt.Errorf("%w: %v", ErrAdapterFailed, err)
	}

	e.mutex.Lock()
	e.engine, e.hop, e.hopPort, e.uapi, e.adapter = engine, closeOuter, raised.port, listener, adapter
	e.hopBind, e.sizes, e.guessed = hopBind, fitted, !measured
	e.fork, e.servers = fork, raised.servers
	e.mutex.Unlock()
	return nil
}

// newPort reopens the sockets of the hop that leaves the machine, the engine's
// own when it goes straight.
func (e *engineCarrier) newPort() error {
	e.mutex.Lock()
	engine, hopPort := e.engine, e.hopPort
	e.mutex.Unlock()
	if hopPort != nil {
		return hopPort()
	}
	if engine == nil {
		return ErrStartFailed
	}
	return awgtunnel.NewPort(engine)
}

// listenUAPI serves the engine's UAPI on its socket, for the session's own
// readings and for `awg show`.
func listenUAPI(engine *device.Device, newPort func() error) (net.Listener, error) {
	file, err := ipc.UAPIOpen(Name)
	if err != nil {
		return nil, err
	}
	listener, err := ipc.UAPIListen(Name, file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	go func() {
		defer logging.Recover("serving the UAPI")
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go awgtunnel.ServeUAPI(engine, connection, newPort)
		}
	}()
	return listener, nil
}

// planOf is what the tunnel service lays on Windows: the addresses, the routes
// unless the session lays its own (`Table = off`), and the resolvers. A device
// the kernel keeps IPv6 off takes the IPv4 half and refuses the other.
func planOf(config *wgConfig) route.Plan {
	ipv6 := route.CarriesIPv6(Name)
	plan := route.Plan{}
	for _, address := range config.Interface.Addresses {
		if prefix, ok := prefixOf(address); ok && (ipv6 || prefix.Addr().Is4()) {
			plan.Addresses = append(plan.Addresses, prefix)
		}
	}
	if !config.Interface.TableOff {
		for _, peer := range config.Peers {
			for _, allowed := range peer.AllowedIPs {
				if prefix, ok := prefixOf(allowed); ok {
					plan.Routes = append(plan.Routes, prefix.Masked())
				}
			}
		}
	}
	for _, resolver := range config.Interface.DNS {
		if address, ok := netip.AddrFromSlice(resolver); ok && (ipv6 || address.Unmap().Is4()) {
			plan.DNS = append(plan.DNS, address.Unmap())
		}
	}
	return plan
}

func prefixOf(network wgconf.IPCidr) (netip.Prefix, bool) {
	address, ok := netip.AddrFromSlice(network.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address.Unmap(), int(network.Cidr)), true
}

// The engine runs from the moment create returns until [remove] or its death.
func (e *engineCarrier) current() *wgConfig {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	return e.config
}

// sizesFor is [sizesOf] with this session's adapter left out of the uplinks.
func (e *engineCarrier) sizesFor(config *wgConfig, entry *Entry) (sizes, bool) {
	e.mutex.Lock()
	var exclude uint64
	if e.adapter != nil {
		exclude = e.adapter.LUID()
	}
	e.mutex.Unlock()
	return sizesOf(config, entry, exclude)
}

// followUplink sizes a session that names no size to the uplink again, as
// amneziawg-windows does whenever the default route moves. A first hop sized
// by the session would have to be raised anew, which is left to a restart.
func (e *engineCarrier) followUplink() (bool, error) {
	e.mutex.Lock()
	config, entry, adapter, running := e.config, e.entry, e.adapter, e.sizes
	e.mutex.Unlock()
	if config == nil || adapter == nil || config.Interface.MTU != 0 {
		return false, nil
	}
	fitted, measured := e.sizesFor(config, entry)
	if !measured {
		return false, errUplinkUnread
	}
	if fitted.hops != running.hops {
		return true, nil
	}
	if fitted != running {
		if err := adapter.SetMTU(uint32(fitted.session)); err != nil {
			return false, err
		}
		logging.Printf("the uplink moved the tunnel from %d to %d", running.session, fitted.session)
	}
	e.mutex.Lock()
	e.sizes, e.guessed = fitted, false
	e.mutex.Unlock()
	return false, nil
}

func (e *engineCarrier) resize(mtu uint16) (bool, error) {
	e.mutex.Lock()
	config, entry, adapter, running := e.config, e.entry, e.adapter, e.sizes
	e.mutex.Unlock()
	if config == nil || adapter == nil {
		return false, nil
	}
	next := withMTU(config, mtu)
	fitted, measured := e.sizesFor(next, entry)
	if fitted.hops != running.hops {
		return false, nil
	}
	if fitted.session != running.session {
		if err := adapter.SetMTU(uint32(fitted.session)); err != nil {
			return false, err
		}
	}
	e.mutex.Lock()
	e.config, e.sizes, e.guessed = next, fitted, !measured
	e.mutex.Unlock()
	return true, nil
}

func (e *engineCarrier) sizeGuessed() bool {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	return e.guessed
}

// raiseHop is what the engine is carried on: the default bind going straight, or
// [entry] raised on it [at] its sizes.
func raiseHop(entry *Entry, logger *device.Logger, at hopSizes) (raisedEntry, error) {
	if entry == nil {
		return raisedEntry{bind: defaultBind(), close: func() {}}, nil
	}
	return entry.raise(uplinkPrefix(), defaultBind(), logger, at)
}

// takes keeps the engine for a session going straight or through the same first
// hop, a new exit being a new peer inside it. [reshape] sizes the TUN.
func (e *engineCarrier) takes(next *wgConfig, entry *Entry) (bool, bool) {
	e.mutex.Lock()
	running, was, carried := e.entry, e.sizes, e.hopBind != nil
	e.mutex.Unlock()
	if !sameEntry(running, entry) {
		return carried, carried
	}
	// The running one, whose server is resolved.
	fitted, _ := e.sizesFor(next, running)
	return true, fitted.hops != was.hops
}

// enter carries the engine on [entry], or straight on a default bind of its own
// where it is nil. The engine sets its mark on the bind it reopens.
func (e *engineCarrier) enter(next *wgConfig, entry *Entry) (func(bool), error) {
	e.mutex.Lock()
	engine, hopBind, closeRunning := e.engine, e.hopBind, e.hop
	fork, servers := e.fork, e.servers
	e.mutex.Unlock()
	if engine == nil || hopBind == nil {
		return nil, ErrStartFailed
	}
	fitted, _ := e.sizesFor(next, entry)
	logger := device.NewLogger(device.LogLevelError, "awg: ")
	raised, err := raiseHop(entry, logger, fitted.hops)
	if err != nil {
		return nil, err
	}
	running := hopBind.swap(raised.bind)
	if err := engine.BindUpdate(); err != nil {
		hopBind.swap(running)
		if again := engine.BindUpdate(); again != nil {
			logging.Printf("the engine could not go back to its first hop: %v", again)
		}
		raised.close()
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	fork.Follow(raised.servers)
	return func(kept bool) {
		if kept {
			e.mutex.Lock()
			e.servers = raised.servers
			e.entry, e.hop, e.hopPort = entry, raised.close, raised.port
			e.sizes.hops = fitted.hops
			e.mutex.Unlock()
			closeRunning()
			return
		}
		fork.Follow(servers)
		hopBind.swap(running)
		if err := engine.BindUpdate(); err != nil {
			logging.Printf("the engine could not go back to its first hop: %v", err)
		}
		raised.close()
	}, nil
}

// reshape sizes the TUN to what [entry] leaves a session on [next], which the
// engine hears from netlink, and moves the addresses.
func (e *engineCarrier) reshape(next *wgConfig, entry *Entry) error {
	fitted, measured := e.sizesFor(next, entry)
	e.mutex.Lock()
	running, adapter, was := e.config, e.adapter, e.sizes.session
	e.mutex.Unlock()
	if running == nil || adapter == nil {
		return ErrAdapterFailed
	}
	if fitted.session != was {
		if err := adapter.SetMTU(uint32(fitted.session)); err != nil {
			return err
		}
	}
	before, after := planOf(running), planOf(next)
	if err := adapter.Readdress(before.Addresses, after.Addresses, after.DNS); err != nil {
		var back []error
		if again := adapter.Readdress(after.Addresses, before.Addresses, before.DNS); again != nil {
			back = append(back, fmt.Errorf("addresses: %w", again))
		}
		if fitted.session != was {
			if again := adapter.SetMTU(uint32(was)); again != nil {
				back = append(back, fmt.Errorf("size: %w", again))
			}
		}
		if len(back) > 0 {
			return errors.Join(err, fmt.Errorf("%w: %w", errNotPutBack, errors.Join(back...)))
		}
		return err
	}
	e.mutex.Lock()
	e.config, e.sizes.session, e.guessed = next, fitted.session, !measured
	e.mutex.Unlock()
	return nil
}

// The engine in this process blocks nothing of its own: the kill switch does.
func (e *engineCarrier) raiseOpen(bool)  {}
func (e *engineCarrier) open() error     { return nil }
func (e *engineCarrier) restrict() error { return nil }

// serviceRoutes are the routes [create] lays from the config.
func serviceRoutes(config *wgConfig) []netip.Prefix { return planOf(config).Routes }

func (e *engineCarrier) watch() carrierWatch {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if e.engine == nil {
		return endedWatch{}
	}
	return engineWatch{ended: e.engine.Wait()}
}

type engineWatch struct {
	ended chan struct{}
}

func (w engineWatch) phase() (carrierPhase, error) {
	select {
	case <-w.ended:
		logging.Printf("the tunnel engine stopped by itself")
		return phaseEnded, failedAt(StageEngineExited, ErrStartFailed, nil)
	default:
		return phaseRunning, nil
	}
}

func (w engineWatch) close() {}

type endedWatch struct{}

func (endedWatch) phase() (carrierPhase, error) {
	return phaseEnded, failedAt(StageEngineMissing, ErrStartFailed, nil)
}

func (endedWatch) close() {}

// remove takes the engine down with its routes, rules and resolvers. With
// nothing running it still clears what a process that died left in the
// tables, and a resolv.conf it had replaced.
func (e *engineCarrier) remove() error {
	e.mutex.Lock()
	engine, hop, listener, adapter := e.engine, e.hop, e.uapi, e.adapter
	e.engine, e.hop, e.hopPort, e.uapi, e.adapter, e.config, e.entry = nil, nil, nil, nil, nil, nil, nil
	e.hopBind, e.fork, e.servers = nil, nil, nil
	e.mutex.Unlock()
	if hop != nil {
		defer hop()
	}

	if listener != nil {
		_ = listener.Close()
	}
	if adapter != nil {
		adapter.Clear()
	}
	if engine != nil {
		engine.Close()
		return nil
	}
	route.Leftover()
	if err := route.RestoreResolvConf(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
