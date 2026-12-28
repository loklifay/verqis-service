//go:build windows || linux

package killswitch

import (
	"net/netip"
	"slices"
	"sync"

	"verqis-service/internal/logging"
)

// InvisibilityState is what the refusal of the local network does now.
type InvisibilityState string

const (
	// Not asked for, or no session's adapter is up.
	InvisibilityOff InvisibilityState = ""

	InvisibilityActive InvisibilityState = "active"

	// The set would not install: the network still reaches the machine, or an earlier set stands.
	InvisibilityFailed InvisibilityState = "failed"
)

// invisibleSet holds the filters of one platform.
type invisibleSet interface {
	// install replaces whatever stands, so nothing is open in between.
	install(plan []blockFilter) error
	release() error
}

// Invisibility refuses what the local network opens toward the machine while a
// session's adapter is up and the client asked for it. Every change replaces the set whole.
type Invisibility struct {
	mutex   sync.Mutex
	set     invisibleSet
	wanted  bool
	ports   []uint16
	session *invisibleSession
	applied []blockFilter
	state   InvisibilityState
	retry   setRetry

	// onLink is the subnet of the network the machine stands in, refused beside the session's set.
	onLink netip.Prefix
}

// InvisibilityReport is what the diagnostics snapshot says, without addresses.
type InvisibilityReport struct {
	Wanted   bool
	State    InvisibilityState
	Filters  int
	Networks int
	Ports    int
}

type invisibleSession struct {
	tunnel   uint64
	networks []netip.Prefix
}

func NewInvisibility() *Invisibility {
	return &Invisibility{set: newInvisibleSet()}
}

// Sweep takes down a set a previous run left: nftables keeps a table after its
// process is gone.
func (i *Invisibility) Sweep() {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	if err := i.set.release(); err != nil {
		logging.Printf("invisibility: what an earlier run left did not come off: %v", err)
	}
}

func (i *Invisibility) SetWanted(wanted bool) {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	i.wanted = wanted
	i.reconcileLocked()
}

func (i *Invisibility) Wanted() bool {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	return i.wanted
}

// PermitPorts names the TCP ports the client opened to the local network, in full every time.
func (i *Invisibility) PermitPorts(ports []uint16) {
	ports = slices.Clone(ports)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	i.mutex.Lock()
	defer i.mutex.Unlock()
	i.ports = ports
	i.reconcileLocked()
}

// SessionUp is an adapter that came up, [networks] is the session's local network.
func (i *Invisibility) SessionUp(tunnel uint64, networks []netip.Prefix) {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	i.session = &invisibleSession{tunnel: tunnel, networks: slices.Clone(networks)}
	i.reconcileLocked()
}

// StandIn names the subnet of the network under the tunnel, the zero prefix is none.
func (i *Invisibility) StandIn(subnet netip.Prefix) {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	if subnet == i.onLink {
		return
	}
	i.onLink = subnet
	i.reconcileLocked()
}

func (i *Invisibility) Report() InvisibilityReport {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	report := InvisibilityReport{Wanted: i.wanted, State: i.state, Filters: len(i.applied)}
	if i.session != nil && i.state == InvisibilityActive {
		report.Networks = len(i.networksLocked())
		report.Ports = len(i.ports)
	}
	return report
}

func (i *Invisibility) SessionDown() {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	i.session = nil
	i.reconcileLocked()
}

func (i *Invisibility) State() InvisibilityState {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	return i.state
}

// networksLocked is the session's set with the network's own subnet, unless the
// set already covers it.
func (i *Invisibility) networksLocked() []netip.Prefix {
	networks := i.session.networks
	if !i.onLink.IsValid() || slices.ContainsFunc(networks, func(network netip.Prefix) bool {
		return network.Bits() <= i.onLink.Bits() && network.Contains(i.onLink.Addr())
	}) {
		return networks
	}
	return append(slices.Clone(networks), i.onLink)
}

func (i *Invisibility) reconcileLocked() {
	var plan []blockFilter
	if i.wanted && i.session != nil {
		plan = planInvisible(i.session.tunnel, i.networksLocked(), i.ports)
	}
	if len(plan) == 0 {
		if i.applied == nil {
			i.state = InvisibilityOff
			return
		}
		if err := i.set.release(); err != nil {
			i.state = InvisibilityFailed
			logging.Printf("invisibility: the filters did not come off, trying again in %v: %v",
				i.retry.after(&i.mutex, i.reconcileLocked), err)
			return
		}
		i.applied = nil
		i.state = InvisibilityOff
		i.retry.Settled()
		logging.Printf("invisibility: the local network reaches the machine again")
		return
	}
	if i.state == InvisibilityActive && slices.EqualFunc(plan, i.applied, sameFilter) {
		return
	}
	if err := i.set.install(plan); err != nil {
		logging.Printf("invisibility: the local network still reaches the machine: %v", err)
		i.state = InvisibilityFailed
		return
	}
	i.applied = plan
	i.state = InvisibilityActive
	logging.Printf("invisibility: %d filters refuse what the local network opens, %d ports excepted",
		len(plan), len(i.ports))
}
