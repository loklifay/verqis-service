// Package netrules decides what a change of network means for the tunnel. The
// service decides alone because it runs whether or not a window is open.
package netrules

import (
	"strings"
	"sync"

	"verqis-service/internal/netid"
)

// Rules are the trusted networks, where the machine holds no tunnel.
type Rules struct {
	Trusted []Place `json:"trusted,omitempty"`

	// Connect is the client's "connect automatically": whether an untrusted network
	// raises the tunnel, beyond restoring one a trusted network lowered.
	Connect bool `json:"connect,omitempty"`
}

func (r Rules) Empty() bool { return len(r.Trusted) == 0 }

// Place is a trusted network. One bound to its router is no other network of the same
// addresses, and the same one only while the router names itself.
type Place struct {
	netid.Fingerprint
	GatewayMAC string `json:"gatewayMac,omitempty"`
}

func (r Rules) Trusts(network netid.Network) bool {
	if !network.Known() {
		return false
	}
	for _, trusted := range r.Trusted {
		if trusted.Fingerprint == network.Fingerprint &&
			(trusted.GatewayMAC == "" || strings.EqualFold(trusted.GatewayMAC, network.GatewayMAC)) {
			return true
		}
	}
	return false
}

// Action is what the tunnel is to do about where the machine is standing.
type Action string

const (
	Nothing Action = ""
	Lower   Action = "lower"
	Raise   Action = "raise"
)

// Tunnel is what the rules see of the tunnel: a start still on its way, such as
// an engine resolving its server, shows nothing yet and is no tunnel to raise.
type Tunnel int

const (
	TunnelDown Tunnel = iota
	TunnelComing
	TunnelUp
)

// Decider is the rules plus whether a rule holds the tunnel down and where it was
// last switched off by hand.
type Decider struct {
	mutex sync.Mutex
	rules Rules

	// downByRule marks a tunnel a rule lowered and will raise again, the status shows it.
	downByRule bool

	// raiseOwed stays set from a raise until a tunnel is seen up, forConnect marks a raise Connect alone decided.
	raiseOwed  bool
	forConnect bool

	// stoppedIn is where the tunnel was switched off by hand, the rules leave it off until the network changes.
	stoppedIn netid.Fingerprint

	// heldIn is where a hand last touched the tunnel, no rule acts there until the network changes.
	heldIn netid.Fingerprint

	// unread marks stored rules that could not be read yet, no rule acts on them.
	unread bool
}

// Unread records stored rules that could not be read. [SetRules] or
// [Decider.Restore] ends it.
func (d *Decider) Unread() {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.unread = true
}

// Known is whether the rules are the stored or the client's ones.
func (d *Decider) Known() bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return !d.unread
}

// Restore takes the stored rules read late, unless the client stated its own
// meanwhile, and answers whether they were taken.
func (d *Decider) Restore(rules Rules) bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if !d.unread {
		return false
	}
	d.setRulesLocked(rules)
	return true
}

// Hold records a hand on the tunnel in [current].
func (d *Decider) Hold(current netid.Fingerprint) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.heldIn = current
}

// Held answers whether a hand holds the rules in [current], and lets go of a
// hold made somewhere else.
func (d *Decider) Held(current netid.Fingerprint) bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.heldLocked(current)
}

func (d *Decider) heldLocked(current netid.Fingerprint) bool {
	if !d.heldIn.Known() {
		return false
	}
	if d.heldIn != current {
		d.heldIn = netid.Fingerprint{}
		return false
	}
	return true
}

func (d *Decider) SetRules(rules Rules) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.setRulesLocked(rules)
}

func (d *Decider) setRulesLocked(rules Rules) {
	d.rules = rules
	d.unread = false
	if d.forConnect && !rules.Connect {
		d.raiseOwed, d.forConnect = false, false
	}
	if rules.Empty() {
		// The rule that held the tunnel down is gone, so what it took down is owed back.
		d.raiseOwed = d.raiseOwed || d.downByRule
		d.downByRule = false
	}
}

func (d *Decider) Rules() Rules {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.rules
}

// Raising is whether a raise the rules decided is still wanted.
func (d *Decider) Raising() bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.raiseOwed
}

func (d *Decider) DownByRule() bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.downByRule
}

// Started records a tunnel raised by the user or by the end of a pause.
func (d *Decider) Started() {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.downByRule = false
	d.raiseOwed, d.forConnect = false, false
	d.stoppedIn = netid.Fingerprint{}
}

// Stopped records the user switching the tunnel off in [current].
func (d *Decider) Stopped(current netid.Fingerprint) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.downByRule = false
	d.raiseOwed, d.forConnect = false, false
	d.stoppedIn = current
}

// Decide answers what to do about the network the machine settled into. Call it
// only once the network stops changing. An unknown network decides nothing.
func (d *Decider) Decide(network netid.Network, tunnel Tunnel) Action {
	current := network.Fingerprint
	d.mutex.Lock()
	defer d.mutex.Unlock()

	if d.unread || !current.Known() || d.rules.Empty() && !d.raiseOwed {
		return Nothing
	}
	if d.stoppedIn.Known() && d.stoppedIn != current {
		d.stoppedIn = netid.Fingerprint{}
	}
	if d.heldLocked(current) {
		return Nothing
	}

	if d.rules.Trusts(network) {
		if tunnel == TunnelDown {
			return Nothing
		}
		d.downByRule = true
		return Lower
	}

	switch tunnel {
	case TunnelUp:
		d.downByRule = false
		d.raiseOwed, d.forConnect = false, false
		return Nothing
	case TunnelComing:
		return Nothing
	}
	if d.stoppedIn.Known() {
		return Nothing
	}
	// A rule that lowered the tunnel puts it back even without Connect.
	if !d.downByRule && !d.raiseOwed && !d.rules.Connect {
		return Nothing
	}
	d.forConnect = !d.downByRule && (!d.raiseOwed || d.forConnect)
	d.downByRule = false
	d.raiseOwed = true
	return Raise
}
