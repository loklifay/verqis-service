package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"verqis-service/internal/dnsroute"
	"verqis.local/netkit/resolverprobe"
)

// resolverCheckTimeout bounds one question of a check, as the session's own
// resolver bounds one over an encrypted transport.
const resolverCheckTimeout = 6 * time.Second

// CheckResolver asks the resolver at [address] twice over [transport] through
// the live session and says at which stage it failed. [ErrCannotProbe] is a
// session that cannot ask, or a transport with no check.
func (m *Manager) CheckResolver(
	ctx context.Context, address netip.Addr, transport resolverprobe.Transport,
) (resolverprobe.Verdict, error) {
	active := m.activeBackend()
	if active == nil {
		return resolverprobe.Verdict{}, ErrCannotProbe
	}
	return active.checkResolver(ctx, address.Unmap(), transport)
}

// checkResolver judges only a resolver the session would ask inside the tunnel:
// for one routed past it the answer would be about another path.
func (c *Controller) checkResolver(
	ctx context.Context, address netip.Addr, transport resolverprobe.Transport,
) (resolverprobe.Verdict, error) {
	port, err := transport.Port()
	if err != nil {
		return resolverprobe.Verdict{}, errors.Join(ErrCannotProbe, err)
	}
	c.checking.Lock()
	defer c.checking.Unlock()
	if ctx.Err() != nil {
		return resolverprobe.Verdict{}, errors.Join(ErrCannotProbe, ctx.Err())
	}
	if !c.routesIntoTunnel(address) {
		return resolverprobe.Verdict{}, ErrCannotProbe
	}
	dialer, err := c.inTunnelDialer()
	if err != nil {
		return resolverprobe.Verdict{}, err
	}
	c.mutex.Lock()
	generation := c.generation
	c.mutex.Unlock()
	if transport != resolverprobe.TransportPlain {
		shut, err := c.openGuardTo(generation, address)
		if err != nil {
			return resolverprobe.Verdict{}, errors.Join(ErrCannotProbe, err)
		}
		defer shut()
	}

	verdict, err := askedOver(ctx, transport, netip.AddrPortFrom(address, port),
		func(ctx context.Context, network string, destination netip.AddrPort) (net.Conn, error) {
			return dialer.DialContext(ctx, network, destination.String())
		})
	if err != nil {
		return resolverprobe.Verdict{}, errors.Join(ErrCannotProbe, err)
	}
	if !c.current(generation) {
		return resolverprobe.Verdict{}, ErrCannotProbe
	}
	return verdict, nil
}

func askedOver(
	ctx context.Context, transport resolverprobe.Transport, resolver netip.AddrPort, dial resolverprobe.Dial,
) (resolverprobe.Verdict, error) {
	if transport == resolverprobe.TransportQUIC {
		return dnsroute.CheckQUIC(ctx, resolver, dial, nil, resolverCheckTimeout), nil
	}
	return resolverprobe.Check(ctx, resolver, transport, dial, nil, resolverCheckTimeout)
}

func (c *Controller) routesIntoTunnel(address netip.Addr) bool {
	c.mutex.Lock()
	table := c.tableLocked()
	c.mutex.Unlock()
	verdict := table.explain("", []netip.Addr{address}, unattributed)[0]
	return verdict.Direction == string(dnsroute.DirectionTunnel)
}

// openGuardTo lets this process reach [address] on the encrypted ports, which
// the guard blocks for the public resolvers, until the answer is called.
func (c *Controller) openGuardTo(generation int, address netip.Addr) (shut func(), err error) {
	c.mutex.Lock()
	routing := c.routing
	c.mutex.Unlock()
	if !routing.GuardsNames() || slices.Contains(routing.EncryptedUpstream(), address) {
		return func() {}, nil
	}
	c.letThroughGuard(address)
	if err := c.installDNSGuard(generation, routing); err != nil {
		c.letThroughGuard(netip.Addr{})
		return nil, err
	}
	c.guardLatest(generation, routing)
	return func() {
		c.letThroughGuard(netip.Addr{})
		c.mutex.Lock()
		routing := c.routing
		c.mutex.Unlock()
		c.startDNSGuard(generation, routing)
		c.guardLatest(generation, routing)
	}, nil
}

func (c *Controller) letThroughGuard(address netip.Addr) {
	c.mutex.Lock()
	c.checkedResolver = address
	c.mutex.Unlock()
}

// guardLatest installs the guard again where a live change moved it since
// [installed] was read: the older set may have gone in last.
func (c *Controller) guardLatest(generation int, installed NameRouting) {
	for c.current(generation) {
		c.mutex.Lock()
		routing := c.routing
		c.mutex.Unlock()
		if !guardMoves(installed, routing) {
			return
		}
		c.startDNSGuard(generation, routing)
		installed = routing
	}
}

func (c *proxyController) checkResolver(context.Context, netip.Addr, resolverprobe.Transport) (resolverprobe.Verdict, error) {
	return resolverprobe.Verdict{}, ErrCannotProbe
}

// The core dials its resolvers by its own routing, which no check here follows.
func (c *xrayController) checkResolver(context.Context, netip.Addr, resolverprobe.Transport) (resolverprobe.Verdict, error) {
	return resolverprobe.Verdict{}, ErrCannotProbe
}
