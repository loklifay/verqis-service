package tunnel

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"verqis.local/netkit/proxyport"

	"verqis-service/internal/logging"
)

// ErrNoGuestPort is an invitation with no shared port of this process to let a
// guest in at. The XRay core holds its own port and knows one user.
var ErrNoGuestPort = errors.New("no shared port takes guests")

// AdmitProxyGuest lets [invited] in at the session's port. The credentials stay
// in memory, through a raise the service makes itself, and end with the session.
func (m *Manager) AdmitProxyGuest(invited proxyport.Guest) error {
	if err := m.proxy.admitGuest(invited); err != nil {
		return err
	}
	m.emitState()
	return nil
}

// RevokeProxyGuest closes what the guest has open, answering false where nobody
// of that [id] is let in.
func (m *Manager) RevokeProxyGuest(id string) bool {
	revoked := m.proxy.revokeGuest(id)
	if revoked {
		m.emitState()
	}
	return revoked
}

func (c *proxyController) admitGuest(invited proxyport.Guest) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.server == nil || !c.shared {
		return ErrNoGuestPort
	}
	if err := c.server.Admit(invited); err != nil {
		return err
	}
	if c.generation != c.endedGuests {
		c.guests = append(c.guests, invited)
	}
	return nil
}

func (c *proxyController) revokeGuest(id string) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.guests = slices.DeleteFunc(c.guests, func(held proxyport.Guest) bool { return held.ID == id })
	return c.server != nil && c.server.Revoke(id)
}

// readmitGuestsLocked lets the guests of a session raised again in at its new
// port. One whose time is over by now is refused there and forgotten here.
func (c *proxyController) readmitGuestsLocked() {
	c.guests = slices.DeleteFunc(c.guests, func(held proxyport.Guest) bool {
		return !c.shared || c.server.Admit(held) != nil
	})
}

// forgetGuests ends the guests with the session, whose port may still let one in until it closes.
func (c *proxyController) forgetGuests() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.guests = nil
	c.endedGuests = c.generation
}

// onLink answers whether [address] is on a network this machine stands in, and
// yes to every one while those would not read.
func onLink(address netip.Addr) bool {
	held, err := net.InterfaceAddrs()
	if err != nil {
		logging.Printf("proxy: the networks of this machine would not read, its guests stay out of every address: %v", err)
		return true
	}
	return slices.ContainsFunc(held, func(on net.Addr) bool {
		network, ok := on.(*net.IPNet)
		return ok && network.Contains(net.IP(address.AsSlice()))
	})
}
