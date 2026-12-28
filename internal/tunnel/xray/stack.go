package xray

import (
	"context"
	"fmt"
	"net/url"
	"sync"

	"github.com/amnezia-vpn/amnezia-tun2socks/v2/core"
	"github.com/amnezia-vpn/amnezia-tun2socks/v2/core/device"
	"github.com/amnezia-vpn/amnezia-tun2socks/v2/core/device/tun"
	t2slog "github.com/amnezia-vpn/amnezia-tun2socks/v2/log"
	"github.com/amnezia-vpn/amnezia-tun2socks/v2/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// userspaceStack is tun2socks's stack over the adapter, raised here because its
// engine owns the device and lets no family be refused.
type userspaceStack struct {
	device  device.Device
	stack   *stack.Stack
	refuser *refuser
}

func startStack(name string, mtu uint32, proxyURL string, refuseIPv6 bool) (*userspaceStack, error) {
	if adapterCloses.stuck.Load() != 0 {
		return nil, errAdapterStuck
	}
	address, err := url.Parse(proxyURL)
	if err != nil {
		return nil, err
	}
	upstream, err := newAttributed(address)
	if err != nil {
		return nil, err
	}
	quietenTun2Socks()

	link, err := tun.Open(name, mtu)
	if err != nil {
		return nil, err
	}
	result := &userspaceStack{device: link}
	var endpoint stack.LinkEndpoint = link
	if refuseIPv6 {
		if result.refuser, err = newRefuser(link, link.MTU()); err != nil {
			link.Close()
			return nil, err
		}
		endpoint = &familyGate{LinkEndpoint: link, refuser: result.refuser}
	}

	tunnel.T().SetProxy(upstream)
	if result.stack, err = core.CreateStack(&core.Config{
		LinkEndpoint:     endpoint,
		TransportHandler: tunnel.T(),
	}); err != nil {
		result.Close()
		return nil, err
	}
	return result, nil
}

var tun2socksLogger sync.Once

func quietenTun2Socks() {
	tun2socksLogger.Do(func() {
		logger, err := t2slog.NewLeveled(t2slog.WarnLevel)
		if err != nil {
			return
		}
		t2slog.SetLogger(logger)
	})
}

// The device is detached before it closes and closes before the stack is
// waited on: the Linux reader stops only through an eventfd the device's Close
// takes away, the Windows one only when the device closes under its read.
func (s *userspaceStack) Close() {
	if s.stack != nil {
		s.stack.Close()
		for id := range s.stack.NICInfo() {
			s.stack.RemoveNIC(id)
		}
	}
	s.device.Close()
	if s.stack != nil {
		s.stack.Wait()
	}
	if s.refuser != nil {
		s.refuser.Close()
	}
}

// familyGate hands IPv6 to the refuser before the stack sees it, as the stack
// completes a handshake before the core dials and could then only reset.
type familyGate struct {
	stack.LinkEndpoint
	refuser *refuser
}

func (g *familyGate) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher == nil {
		g.LinkEndpoint.Attach(nil)
		return
	}
	g.LinkEndpoint.Attach(&gatedDispatcher{NetworkDispatcher: dispatcher, refuser: g.refuser})
}

type gatedDispatcher struct {
	stack.NetworkDispatcher
	refuser *refuser
}

func (d *gatedDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, packet *stack.PacketBuffer) {
	if protocol == header.IPv6ProtocolNumber {
		d.refuser.link.InjectInbound(protocol, packet)
		return
	}
	d.NetworkDispatcher.DeliverNetworkPacket(protocol, packet)
}

// refuser is a stack with no handlers, so what it accepts it answers as a host
// with nothing listening: a reset to TCP, port unreachable to UDP.
type refuser struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	cancel context.CancelFunc
	done   chan struct{}
}

const refuserNIC tcpip.NICID = 1

func newRefuser(out stack.LinkEndpoint, mtu uint32) (*refuser, error) {
	link := channel.New(64, mtu, "")
	refused := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6},
	})
	if err := refused.CreateNIC(refuserNIC, link); err != nil {
		refused.Close()
		return nil, fmt.Errorf("the IPv6 refuser: %s", err)
	}
	// Every destination is somebody else's, and spoofing lets the answer come from it.
	if err := refused.SetPromiscuousMode(refuserNIC, true); err != nil {
		refused.Close()
		return nil, fmt.Errorf("the IPv6 refuser: %s", err)
	}
	if err := refused.SetSpoofing(refuserNIC, true); err != nil {
		refused.Close()
		return nil, fmt.Errorf("the IPv6 refuser: %s", err)
	}
	refused.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: refuserNIC}})

	ctx, cancel := context.WithCancel(context.Background())
	result := &refuser{stack: refused, link: link, cancel: cancel, done: make(chan struct{})}
	go result.answer(ctx, out)
	return result, nil
}

func (r *refuser) answer(ctx context.Context, out stack.LinkEndpoint) {
	defer close(r.done)
	for {
		packet := r.link.ReadContext(ctx)
		if packet == nil {
			return
		}
		var list stack.PacketBufferList
		list.PushBack(packet)
		_, err := out.WritePackets(list)
		packet.DecRef()
		// Only a closing adapter refuses a write, and the session goes with it.
		if err != nil {
			return
		}
	}
}

func (r *refuser) Close() {
	r.cancel()
	<-r.done
	r.link.Close()
	r.stack.Close()
	r.stack.Wait()
}
