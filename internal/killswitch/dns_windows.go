package killswitch

import (
	"errors"
	"net/netip"
	"sync"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/wfp"
)

var errNoResolver = errors.New("dns guard: no resolver to permit")

// DNSGuard keeps name resolution inside the tunnel while the routes are ours.
// It owns its filters apart from [Guard]: the two answer different questions.
type DNSGuard struct {
	turn   guardTurn
	engine *wfp.Engine

	// names is the name resolution table, nil is the machine's.
	names *nameTable
}

type nameRule interface {
	point(resolvers []netip.Addr) error
	forget() error
}

type registryNameRule struct{}

func (registryNameRule) point(resolvers []netip.Addr) error { return pointNamesAt(resolvers) }
func (registryNameRule) forget() error                      { return forgetNamesRule() }

// nameTable is the product's one rule in the name resolution table. Its key is
// fixed and outlives the process, so it is one per machine.
type nameTable struct {
	mutex sync.Mutex
	// rule is the name resolution rule, nil is the registry's.
	rule nameRule
	// wanted is where the rule should send names, empty wants it gone.
	wanted []netip.Addr
	// owed is a rule that is not yet what [wanted] says, put right on a retry.
	owed  bool
	retry setRetry
}

var machineNames nameTable

func (g *DNSGuard) table() *nameTable {
	if g.names == nil {
		return &machineNames
	}
	return g.names
}

// want reconciles the rule with [resolvers], again later while it will not follow.
// A rule that will not point is taken out: stale, it sends every name to resolvers the filters block.
func (t *nameTable) want(resolvers []netip.Addr) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.wanted = resolvers
	t.reconcileLocked()
}

func (t *nameTable) reconcileLocked() {
	if err := t.applyLocked(); err != nil {
		t.owed = true
		logging.Printf("dns guard: the name resolution rule is not the one wanted, trying again in %v: %v",
			t.retry.after(&t.mutex, t.owedLocked), err)
		return
	}
	t.owed = false
	t.retry.Settled()
}

func (t *nameTable) applyLocked() error {
	rule := t.rule
	if rule == nil {
		rule = registryNameRule{}
	}
	if len(t.wanted) == 0 {
		return rule.forget()
	}
	err := rule.point(t.wanted)
	if err == nil {
		return nil
	}
	return errors.Join(err, rule.forget())
}

func (t *nameTable) owedLocked() {
	if t.owed {
		t.reconcileLocked()
	}
}

// Protect installs the filters while [current] holds, or answers [ErrSessionGone].
// [allowed] is the tunnel's DNS, the observing resolver first. Beside the split tunnel
// driver they go into its DNS sublayer, where its permit for an excluded program outweighs them.
func (g *DNSGuard) Protect(
	allowed, excepted, upstream []netip.Addr, besideDriver bool, current func() bool,
) error {
	plan := planDNSGuard(allowed, excepted, upstream)
	if len(plan) == 0 {
		return errNoResolver
	}
	return g.turn.install(current, func() error { return g.install(plan, allowed, besideDriver) })
}

func (g *DNSGuard) install(plan []dnsFilter, allowed []netip.Addr, besideDriver bool) error {

	add := func(sublayer windows.GUID) func(*wfp.Engine, *wfp.AppID) error {
		return func(engine *wfp.Engine, application *wfp.AppID) error {
			for _, filter := range plan {
				if err := engine.AddFilter(filterFor(filter, application, sublayer)); err != nil {
					return err
				}
			}
			return nil
		}
	}
	var engine *wfp.Engine
	var err error
	if besideDriver {
		if err = splittunnel.EnsureSublayers(); err != nil {
			return err
		}
		engine, err = installBesideDriver("Verqis DNS guard",
			"Keeps name resolution inside the tunnel", add(splittunnel.DNSSublayer))
	} else {
		var sublayer windows.GUID
		if sublayer, err = newSublayerKey(); err != nil {
			return err
		}
		engine, err = installDynamicSet("Verqis DNS guard",
			"Keeps name resolution inside the tunnel", wfp.Sublayer{
				Key:         sublayer,
				Name:        "Verqis-DNS-Guard-Sublayer",
				Description: "Restricts DNS to the resolvers of the tunnel",
			}, add(sublayer))
	}
	if err != nil {
		return err
	}

	previous := g.engine
	g.engine = engine
	previous.Close()

	logging.Printf("dns guard: %d filters keep names on the tunnel resolvers", len(plan))
	g.pointNamesLocked(allowed)
	return nil
}

func (g *DNSGuard) pointNamesLocked(allowed []netip.Addr) {
	g.table().want(allowed)
}

func (g *DNSGuard) forgetNamesLocked() {
	g.table().want(nil)
}

// SweepSessionSets takes out the name resolution rule an earlier run left.
// The filters of a dynamic session ended with its process.
func SweepSessionSets() {
	machineNames.want(nil)
}

func (g *DNSGuard) Release() {
	g.turn.release(func() {
		g.forgetNamesLocked()
		if g.engine != nil {
			g.engine.Close()
			g.engine = nil
			logging.Printf("dns guard: filters released")
		}
	})
}

// filterFor turns one planned filter into the WFP one, each port on both protocols.
func filterFor(planned dnsFilter, application *wfp.AppID, sublayer windows.GUID) wfp.Filter {
	conditions := make([]wfp.Condition, 0, len(planned.Ports)+len(planned.Resolvers)+2)
	for _, port := range planned.Ports {
		conditions = append(conditions, wfp.RemotePort(port))
	}
	conditions = append(conditions,
		wfp.Protocol(protocolUDP),
		wfp.Protocol(protocolTCP),
	)
	switch planned.Match {
	case matchResolvers, matchEncrypted, matchExceptions:
		for _, resolver := range planned.Resolvers {
			conditions = append(conditions, wfp.RemoteAddress(resolver))
		}
	case matchLoopback:
		conditions = append(conditions, wfp.Loopback())
	case matchOwnProcess:
		conditions = append(conditions, wfp.ApplicationID(application))
	case matchOwnUpstream:
		// Conditions on different fields are ANDed.
		conditions = append(conditions, wfp.ApplicationID(application))
		for _, resolver := range planned.Resolvers {
			conditions = append(conditions, wfp.RemoteAddress(resolver))
		}
	case matchAnything:
	}

	layer := wfp.LayerAuthConnectV4
	if planned.Family == familyV6 {
		layer = wfp.LayerAuthConnectV6
	}
	return wfp.Filter{
		Name:       planned.Name,
		Layer:      layer,
		Sublayer:   sublayer,
		Weight:     planned.Weight,
		Permit:     planned.Permit,
		Conditions: conditions,
	}
}
