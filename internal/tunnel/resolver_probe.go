package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"verqis-service/internal/route"
	"verqis.local/netkit/resolverprobe"
)

// ErrCannotProbe is a session that cannot ask a resolver through the tunnel:
// none is up, or its engine has no way to. It says nothing about the resolver.
var ErrCannotProbe = errors.New("no session can ask a resolver now")

// resolverProbeTimeout leaves room to ask again: one lost datagram must not
// decide whether a resolver is there.
const resolverProbeTimeout = 4 * time.Second

// ProbeResolver asks whether a resolver at [address] answers through the live
// session, past this machine's rules, for no longer than [parent] wants it.
// [datagram] insists on UDP, which an XRay session otherwise asks over TCP.
func (m *Manager) ProbeResolver(parent context.Context, address netip.Addr, datagram bool) (bool, error) {
	active := m.activeBackend()
	if active == nil {
		return false, ErrCannotProbe
	}
	ctx, cancel := context.WithTimeout(parent, resolverProbeTimeout)
	defer cancel()
	return active.resolverAnswers(ctx, address, datagram)
}

// resolverAnswers dials from the tunnel adapter itself, so the probe cannot fall
// back to the local network through the tables. The question goes over UDP.
func (c *Controller) resolverAnswers(ctx context.Context, address netip.Addr, _ bool) (bool, error) {
	dialer, err := c.inTunnelDialer()
	if err != nil {
		return false, err
	}
	connection, err := dialer.DialContext(ctx, "udp", netip.AddrPortFrom(address, 53).String())
	if err != nil {
		return false, errors.Join(ErrCannotProbe, err)
	}
	return answeredBy(resolverprobe.Ask(ctx, connection, false))
}

// inTunnelDialer dials from the adapter of the live session, or answers
// [ErrCannotProbe] when there is none to dial from.
func (c *Controller) inTunnelDialer() (*net.Dialer, error) {
	c.mutex.Lock()
	connected := c.state == StateConnected || c.state == StateReconnecting
	luid := c.luid
	c.mutex.Unlock()
	if !connected || luid == 0 {
		return nil, ErrCannotProbe
	}
	control, err := route.InTunnelControl(luid)
	if err != nil {
		return nil, errors.Join(ErrCannotProbe, err)
	}
	return &net.Dialer{Control: control}, nil
}

// answeredBy reads a probe: silence is an answer about the resolver, any other
// failure one about the session.
func answeredBy(err error) (bool, error) {
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, resolverprobe.ErrSilent):
		return false, nil
	default:
		return false, errors.Join(ErrCannotProbe, err)
	}
}

func (c *proxyController) resolverAnswers(context.Context, netip.Addr, bool) (bool, error) {
	return false, ErrCannotProbe
}

func (c *xrayController) resolverAnswers(ctx context.Context, address netip.Addr, datagram bool) (bool, error) {
	c.mutex.Lock()
	session := c.session
	c.mutex.Unlock()
	if session == nil {
		return false, ErrCannotProbe
	}
	answered, err := session.ResolverAnswers(ctx, netip.AddrPortFrom(address, 53), datagram)
	if err != nil {
		return false, errors.Join(ErrCannotProbe, err)
	}
	return answered, nil
}
