package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"verqis-service/internal/route"
	"verqis.local/netkit/resolverprobe"
)

// ResolverComparison is what one name got from the session's resolver through
// the tunnel and from the network's own past it.
type ResolverComparison struct {
	Tunnel  resolverprobe.Side `json:"tunnel"`
	Network resolverprobe.Side `json:"network"`
}

// CompareResolvers asks the session's resolver at [tunnelResolver] and the
// network's first resolver about [name] at once. [ErrCannotProbe] is a session
// that cannot ask through the tunnel.
func (m *Manager) CompareResolvers(parent context.Context, name string, tunnelResolver netip.Addr) (ResolverComparison, error) {
	active := m.activeBackend()
	if active == nil {
		return ResolverComparison{}, ErrCannotProbe
	}
	ctx, cancel := context.WithTimeout(parent, resolverProbeTimeout)
	defer cancel()

	network := make(chan resolverprobe.Side, 1)
	go func() { network <- networkSide(ctx, active.adapterLUID(), name) }()
	tunnel, err := active.lookupInTunnel(ctx, name, netip.AddrPortFrom(tunnelResolver, resolverprobe.Port))
	if err != nil {
		return ResolverComparison{}, err
	}
	return ResolverComparison{Tunnel: tunnel, Network: <-network}, nil
}

// networkSide asks from the interface the machine would leave by without the
// tunnel [exclude], as a program would have before the session came up.
func networkSide(ctx context.Context, exclude uint64, name string) resolverprobe.Side {
	physical, err := route.PhysicalInterface(exclude)
	if err != nil {
		return resolverprobe.Side{Status: resolverprobe.StatusFailed}
	}
	resolver, index := networkResolver(physical)
	dialer := net.Dialer{Control: route.BindControl(index)}
	return resolverprobe.Report(ctx, resolver, func(ctx context.Context, network string, destination netip.AddrPort) (net.Conn, error) {
		return dialer.DialContext(ctx, network, destination.String())
	}, false, name)
}

// networkResolver is the network's first resolver and the interface it is
// asked through: none for one on loopback, which no other interface reaches.
func networkResolver(physical route.Physical) (netip.AddrPort, uint32) {
	if len(physical.Resolvers) == 0 {
		return netip.AddrPort{}, physical.Interface().Index
	}
	resolver := physical.Resolvers[0]
	if resolver.Unmap().IsLoopback() {
		return netip.AddrPortFrom(resolver, resolverprobe.Port), 0
	}
	return netip.AddrPortFrom(resolver, resolverprobe.Port), physical.Interface().Index
}

func (c *Controller) lookupInTunnel(ctx context.Context, name string, resolver netip.AddrPort) (resolverprobe.Side, error) {
	dialer, err := c.inTunnelDialer()
	if err != nil {
		return resolverprobe.Side{}, err
	}
	return resolverprobe.Report(ctx, resolver, func(ctx context.Context, network string, destination netip.AddrPort) (net.Conn, error) {
		return dialer.DialContext(ctx, network, destination.String())
	}, false, name), nil
}

func (c *proxyController) lookupInTunnel(context.Context, string, netip.AddrPort) (resolverprobe.Side, error) {
	return resolverprobe.Side{}, ErrCannotProbe
}

func (c *xrayController) lookupInTunnel(ctx context.Context, name string, resolver netip.AddrPort) (resolverprobe.Side, error) {
	c.mutex.Lock()
	session := c.session
	c.mutex.Unlock()
	if session == nil {
		return resolverprobe.Side{}, ErrCannotProbe
	}
	side, err := session.Lookup(ctx, resolver, name)
	if err != nil {
		return resolverprobe.Side{}, errors.Join(ErrCannotProbe, err)
	}
	return side, nil
}
