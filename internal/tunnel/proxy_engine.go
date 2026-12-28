package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"

	"verqis-service/internal/logging"
	"verqis-service/internal/proxy"

	"verqis.local/netkit/wghop"
)

// proxyEngine is AmneziaWG on a userspace stack instead of an adapter, changing
// nothing on the machine.
type proxyEngine struct {
	// mutex keeps the engine from closing while it is read, a closed one answers as silent.
	mutex  sync.RWMutex
	closed bool
	device *device.Device
	hop    func()
	stack  *netstack.Net
	sizes  sizes
}

// startProxyEngine returns once the engine is up. The first handshake waits for the first flow.
func startProxyEngine(config *wgConfig, entry *Entry) (*proxyEngine, error) {
	addresses := interfaceAddressesOf(config)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: the interface has no address", ErrInvalidConfig)
	}
	resolvers := resolversOf(config)

	fitted, _ := sizesOf(config, entry, 0)
	logger := device.NewLogger(device.LogLevelError, "proxy: ")
	var bind conn.Bind = defaultBind()
	closeOuter := func() {}
	var servers []*wghop.Outer
	if entry != nil {
		raised, err := entry.raise("", bind, logger, fitted.hops)
		if err != nil {
			return nil, err
		}
		bind, closeOuter, servers = raised.bind, raised.close, raised.servers
	}

	tunnel, stack, err := netstack.CreateNetTUN(addresses, resolvers, fitted.session)
	if err != nil {
		closeOuter()
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}

	uapi, err := config.ToUAPI()
	if err != nil {
		_ = tunnel.Close()
		closeOuter()
		return nil, fmt.Errorf("%w: the server address could not be resolved", ErrStartFailed)
	}

	fork := wghop.NewFork(tunnel)
	fork.Follow(servers)
	engine := device.NewDevice(fork, bind, logger)
	if err = engine.IpcSet(uapi); err != nil {
		engine.Close()
		closeOuter()
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if err = engine.Up(); err != nil {
		engine.Close()
		closeOuter()
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	return &proxyEngine{device: engine, hop: closeOuter, stack: stack, sizes: fitted}, nil
}

// LastHandshake is when the peer last answered, zero before it has. With no
// adapter it is this mode's only proof the session works.
func (e *proxyEngine) LastHandshake() time.Time { return e.Statistics().LastHandshake }

// Statistics are the engine's own counters, keepalives and handshakes included.
// A flow the rules sent past the server is not in them.
func (e *proxyEngine) Statistics() Statistics {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	if e.closed {
		return Statistics{}
	}

	var statistics Statistics
	var handshake int64
	for _, peer := range e.device.Counters() {
		statistics.ReceivedBytes += peer.Received
		statistics.SentBytes += peer.Sent
		handshake = max(handshake, peer.LastHandshakeNano)
	}
	if handshake > 0 {
		statistics.LastHandshake = time.Unix(0, handshake)
	}
	return statistics
}

func (e *proxyEngine) Close() {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if e.closed {
		return
	}
	e.closed = true
	e.device.Close()
	e.hop()
}

// Way is how the listener reaches the far side of this session.
func (e *proxyEngine) Way() proxy.Way { return stackWay{stack: e.stack} }

// stackWay dials inside the userspace stack, so its packets are the ones the engine
// encrypts.
type stackWay struct {
	stack *netstack.Net
}

func (s stackWay) Dial(ctx context.Context, where proxy.Target) (net.Conn, error) {
	return s.stack.DialContext(ctx, "tcp", where.HostPort())
}

func (s stackWay) ListenPacket(context.Context) (net.PacketConn, error) {
	return s.stack.ListenUDPAddrPort(netip.AddrPort{})
}

func (s stackWay) Resolve(ctx context.Context, name string) ([]netip.Addr, error) {
	found, err := s.stack.LookupContextHost(ctx, name)
	if err != nil {
		return nil, err
	}
	addresses := make([]netip.Addr, 0, len(found))
	for _, text := range found {
		if address, parsed := netip.ParseAddr(text); parsed == nil {
			addresses = append(addresses, address.Unmap())
		}
	}
	return addresses, nil
}

// proxyLog sends the listener's messages to the service log, without destinations.
func proxyLog(message string) { logging.Printf("proxy: %s", message) }
