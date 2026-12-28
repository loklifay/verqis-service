package killswitch

import (
	"errors"
	"net/netip"
	"sync"

	"verqis-service/internal/flowcond"
	"verqis-service/internal/logging"
	"verqis-service/internal/route"
)

var errNoResolver = errors.New("dns guard: no resolver to permit")

const (
	dnsGuardSet = "dnsguard"
	gateSet     = "gate"
)

// SweepGuests and SettleGuests have nothing to do: what a guest sends is forwarded, and the
// tables of the host see it.
func SweepGuests()  {}
func SettleGuests() {}

// SweepSessionSets takes down the sets of a session an earlier run left, as nftables
// keeps them after the process. The kill switch's set is its guard's to decide.
func SweepSessionSets() {
	for _, name := range []string{dnsGuardSet, gateSet, ruleRefusals.chain, strandedRefusals.chain} {
		set := nftSet{name: name}
		if err := set.remove(); err != nil {
			logging.Printf("%s: what an earlier run left did not come off: %v", name, err)
		}
	}
}

// DNSGuard keeps name resolution inside the tunnel while the routes are ours.
type DNSGuard struct {
	turn guardTurn
	set  nftSet
}

// Protect installs the rules while [current] holds, or answers [ErrSessionGone].
// [besideDriver] lets the excluded programs ask any resolver, as beside the Windows driver.
func (g *DNSGuard) Protect(
	allowed, excepted, upstream []netip.Addr, besideDriver bool, current func() bool,
) error {
	plan := planDNSGuard(allowed, excepted, upstream)
	if len(plan) == 0 {
		return errNoResolver
	}
	rules := make([]nftRule, 0, len(plan))
	for _, filter := range plan {
		rules = append(rules, fromDNS(filter))
	}
	// The service's own questions through the tunnel carry no [route.Mark].
	rules = append(rules, markPermits(route.TunnelMark, 0, weightPermit)...)
	if besideDriver {
		rules = append(rules, markPermits(route.ExcludedMark, 0, weightPermit)...)
	}
	return g.turn.install(current, func() error {
		g.set.name = dnsGuardSet
		if err := g.set.install(rules); err != nil {
			return err
		}
		logging.Printf("dns guard: %d rules keep names on the tunnel resolvers", g.set.installed())
		return nil
	})
}

func (g *DNSGuard) Release() {
	g.turn.release(func() {
		if g.set.name == "" {
			return
		}
		if err := g.set.remove(); err != nil {
			logging.Printf("dns guard: the rules did not come off: %v", err)
			return
		}
		logging.Printf("dns guard: rules released")
	})
}

// TunnelGate keeps programs outside an including list off the tunnel, the chosen ones pass by their mark.
type TunnelGate struct {
	mutex     sync.Mutex
	set       nftSet
	open      bool
	permitted map[netip.Prefix]struct{}

	// answered are what answers opened, carried into a set that replaces this one.
	answered map[netip.Prefix]struct{}

	// What the open gate was started with, for [TunnelGate.Retain] to lay it again.
	tunnelLUID   uint64
	destinations []netip.Prefix
}

func (g *TunnelGate) standsLocked() bool { return g.open }

func (g *TunnelGate) startLocked(tunnelLUID uint64, destinations []netip.Prefix) error {
	g.tunnelLUID, g.destinations = tunnelLUID, destinations
	permitted := withAnswers(destinations, g.answered, netip.Prefix.Compare)
	rules := append(rulesOf(planGate(tunnelLUID, permitted)),
		markPermits(route.ChosenMark, uint32(tunnelLUID), weightPermitOwnService)...)
	g.set.name = gateSet
	if err := g.set.install(rules); err != nil {
		return err
	}
	g.open = true
	g.permitted = make(map[netip.Prefix]struct{}, len(permitted))
	for _, prefix := range validPrefixes(permitted...) {
		g.permitted[prefix] = struct{}{}
	}
	return nil
}

func (g *TunnelGate) Permit(destination netip.Prefix) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if !g.open {
		return nil
	}
	if _, already := g.permitted[destination]; already {
		return nil
	}
	if err := g.set.extend(rulesOf(gatePermits([]netip.Prefix{destination}, familyOf(destination.Addr())))); err != nil {
		return err
	}
	g.permitted[destination] = struct{}{}
	if g.answered == nil {
		g.answered = map[netip.Prefix]struct{}{}
	}
	g.answered[destination] = struct{}{}
	return nil
}

func (g *TunnelGate) Release() {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.answered = nil
	if !g.open {
		return
	}
	g.open = false
	g.permitted = nil
	if err := g.set.remove(); err != nil {
		logging.Printf("tunnel gate: the rules did not come off: %v", err)
	}
}

// RefusalGuard holds the rules of traffic rules that refuse an address, whatever
// the kill switch mode. The set comes down with the session.
type RefusalGuard struct {
	turn    guardTurn
	mutex   sync.Mutex
	set     nftSet
	label   refusalLabel
	open    bool
	refused map[flowcond.Refusal]struct{}

	// answered are what answers refused, carried into a set that replaces this one.
	answered map[flowcond.Refusal]struct{}
}

func (g *RefusalGuard) start(label refusalLabel, refusals Refusals, carry bool) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if !carry {
		g.answered = nil
	}
	entries := withAnswers(refusals.entries(), g.answered, flowcond.Refusal.Compare)
	rules := rulesOf(planRefusalsOf(entries))
	g.set.name = label.chain
	if err := g.set.install(rules); err != nil {
		return err
	}
	g.label = label
	g.open = true
	g.refused = make(map[flowcond.Refusal]struct{}, len(entries))
	for _, entry := range entries {
		if entry.Prefix.IsValid() {
			g.refused[entry] = struct{}{}
		}
	}
	logging.Printf("%s: %d rules refuse %d %s, %d of them for some flows alone",
		label.log, g.set.installed(), len(entries), label.networks, heldCount(entries))
	return nil
}

// Refuse adds one address to the open set, refused for the flows [when] holds. A repeat is a no-op.
func (g *RefusalGuard) Refuse(destination netip.Prefix, when flowcond.Condition) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if !g.open {
		return errNoRefusalSet
	}
	refusal := flowcond.Refusal{Prefix: destination, When: when}
	if _, already := g.refused[refusal]; !already {
		if err := g.set.extend(rulesOf(planRefusalsOf([]flowcond.Refusal{refusal}))); err != nil {
			return err
		}
		g.refused[refusal] = struct{}{}
	}
	if g.answered == nil {
		g.answered = map[flowcond.Refusal]struct{}{}
	}
	g.answered[refusal] = struct{}{}
	return nil
}

func (g *RefusalGuard) release() {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if !g.open {
		return
	}
	refused := len(g.refused)
	g.open = false
	g.refused = nil
	g.answered = nil
	if err := g.set.remove(); err != nil {
		logging.Printf("%s: the rules did not come off: %v", g.label.log, err)
		return
	}
	logging.Printf("%s: the set of %d networks was released", g.label.log, refused)
}

func rulesOf(planned []blockFilter) []nftRule {
	rules := make([]nftRule, 0, len(planned))
	for _, filter := range planned {
		if rule, ok := fromBlock(filter); ok {
			rules = append(rules, rule)
		}
	}
	return rules
}
