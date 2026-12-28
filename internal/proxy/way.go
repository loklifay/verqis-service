package proxy

import (
	"context"
	"net"
	"net/netip"
)

// Way is one side a flow can leave by: the engine's userspace stack or the
// machine's sockets. A name is resolved on the side its flow leaves by.
type Way interface {
	// Dial dials a named target by name, resolved on this side. A flow an address rule decided is dialled by that address.
	Dial(ctx context.Context, where Target) (net.Conn, error)

	// ListenPacket opens one socket on this side for one UDP association.
	ListenPacket(ctx context.Context) (net.PacketConn, error)

	// Resolve returns addresses most preferred first, for the address rules.
	Resolve(ctx context.Context, name string) ([]netip.Addr, error)
}

// Direct is the way past the tunnel: the ordinary sockets of the machine.
type Direct struct {
	// Dialer is set by tests.
	Dialer *net.Dialer

	// Resolver nil means the machine's resolver.
	Resolver *net.Resolver
}

func (d Direct) dialer() *net.Dialer {
	if d.Dialer != nil {
		return d.Dialer
	}
	return &net.Dialer{}
}

func (d Direct) Dial(ctx context.Context, where Target) (net.Conn, error) {
	return d.dialer().DialContext(ctx, "tcp", where.HostPort())
}

func (d Direct) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp", ":0")
}

func (d Direct) Resolve(ctx context.Context, name string) ([]netip.Addr, error) {
	resolver := d.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return resolver.LookupNetIP(ctx, "ip", name)
}
