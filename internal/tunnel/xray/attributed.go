package xray

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/amnezia-vpn/amnezia-tun2socks/v2/metadata"
	"github.com/amnezia-vpn/amnezia-tun2socks/v2/proxy"
	"github.com/amnezia-vpn/amnezia-tun2socks/v2/proxy/socks5"
	handshake "github.com/amnezia-vpn/amnezia-tun2socks/v2/transport/socks5"
	xnet "github.com/xtls/xray-core/common/net"
)

// flowOrigins tells the core whose flow comes by a port of this process: it looks
// a program up by the source, and tun2socks dials every flow from the service.
var flowOrigins = originBook{flows: map[relayPort]netip.AddrPort{}}

func init() { xnet.SetFlowOrigin(flowOrigins.of) }

type relayPort struct {
	network string
	port    uint16
}

type originBook struct {
	mutex sync.Mutex
	flows map[relayPort]netip.AddrPort
}

func (b *originBook) of(network, ip string, port uint16) (string, uint16) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	if source, relayed := b.flows[relayPort{network, port}]; relayed {
		return source.Addr().String(), source.Port()
	}
	return ip, port
}

// keep answers what forgets the flow, called before its socket lets the port go.
func (b *originBook) keep(network string, local net.Addr, source netip.AddrPort) (forget func()) {
	by, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return func() {}
	}
	kept := relayPort{network, by.Port()}
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.flows[kept] = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	return sync.OnceFunc(func() {
		b.mutex.Lock()
		defer b.mutex.Unlock()
		delete(b.flows, kept)
	})
}

// attributed is tun2socks's SOCKS proxy with every flow written in [flowOrigins]
// before the core can route it.
type attributed struct {
	proxy.Proxy
	address string
	user    *handshake.User
}

func newAttributed(address *url.URL) (*attributed, error) {
	upstream, err := socks5.Parse(address)
	if err != nil {
		return nil, err
	}
	result := &attributed{Proxy: upstream, address: address.Host}
	if name := address.User.Username(); name != "" {
		password, _ := address.User.Password()
		result.user = &handshake.User{Username: name, Password: password}
	}
	return result, nil
}

const relayKeepAlive = 30 * time.Second

// DialContext shakes hands itself: the port has to be written down between the dial
// and the request, and the upstream's dial does both at once.
func (a *attributed) DialContext(ctx context.Context, flow *metadata.Metadata) (net.Conn, error) {
	dialer := net.Dialer{KeepAlive: relayKeepAlive}
	dialled, err := dialer.DialContext(ctx, "tcp", a.address)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", a.address, err)
	}
	connection, ok := dialled.(*net.TCPConn)
	if !ok {
		_ = dialled.Close()
		return nil, fmt.Errorf("connect to %s: not a TCP connection", a.address)
	}
	relayed := &relayedConn{
		TCPConn: connection, forget: flowOrigins.keep("tcp", connection.LocalAddr(), flow.SourceAddrPort()),
	}
	target := handshake.SerializeAddr("", flow.DstIP, flow.DstPort)
	if _, err := handshake.ClientHandshake(relayed, target, handshake.CmdConnect, a.user); err != nil {
		_ = relayed.Close()
		return nil, err
	}
	return relayed, nil
}

func (a *attributed) DialUDP(flow *metadata.Metadata) (net.PacketConn, error) {
	association, err := a.Proxy.DialUDP(flow)
	if err != nil {
		return nil, err
	}
	return &relayedPackets{
		PacketConn: association, forget: flowOrigins.keep("udp", association.LocalAddr(), flow.SourceAddrPort()),
	}, nil
}

// relayedConn keeps the half-closes of the connection, which tun2socks asks for.
type relayedConn struct {
	*net.TCPConn
	forget func()
}

func (c *relayedConn) Close() error {
	c.forget()
	return c.TCPConn.Close()
}

type relayedPackets struct {
	net.PacketConn
	forget func()
}

func (p *relayedPackets) Close() error {
	p.forget()
	return p.PacketConn.Close()
}
