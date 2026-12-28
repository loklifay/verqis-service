package killswitch

import (
	"net/netip"
	"sync"

	"verqis-service/internal/flowcond"
	"verqis-service/internal/logging"
	"verqis-service/internal/wfp"
)

// RefusalGuard holds the filters of rules that refuse an address, whatever the kill
// switch mode. The set comes down with the session.
type RefusalGuard struct {
	turn  guardTurn
	set   prefixSet[flowcond.Refusal]
	label refusalLabel

	// The mutex keeps an answer from landing between reading [answered] and replacing the set.
	mutex    sync.Mutex
	answered map[flowcond.Refusal]struct{}
}

func (g *RefusalGuard) start(label refusalLabel, refusals Refusals, carry bool) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if !carry {
		g.answered = nil
	}
	entries := withAnswers(refusals.entries(), g.answered, flowcond.Refusal.Compare)

	plan := planRefusalsOf(entries)
	sublayer, err := newSublayerKey()
	if err != nil {
		return err
	}
	engine, err := installDynamicSet(label.set, label.description, wfp.Sublayer{
		Key:         sublayer,
		Name:        label.sublayer,
		Description: label.sublayerDescription,
	}, func(engine *wfp.Engine, application *wfp.AppID) error {
		return addAll(engine, plan, application, lifetime{sublayer: sublayer})
	})
	if err != nil {
		return err
	}
	g.set.replace(engine, sublayer, entries)
	g.label = label

	logging.Printf("%s: %d filters refuse %d %s, %d of them for some flows alone",
		label.log, len(plan), len(entries), label.networks, heldCount(entries))
	return nil
}

// Refuse adds one address to the open set, refused for the flows [when] holds. A repeat is a no-op.
func (g *RefusalGuard) Refuse(destination netip.Prefix, when flowcond.Condition) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	refusal := flowcond.Refusal{Prefix: destination, When: when}
	open, err := g.set.add(refusal, planRefusalsOf)
	if !open {
		return errNoRefusalSet
	}
	if err == nil {
		if g.answered == nil {
			g.answered = map[flowcond.Refusal]struct{}{}
		}
		g.answered[refusal] = struct{}{}
	}
	return err
}

func (g *RefusalGuard) release() {
	g.mutex.Lock()
	g.answered = nil
	g.mutex.Unlock()
	if refused, released := g.set.release(); released {
		logging.Printf("%s: the set of %d networks was released", g.label.log, refused)
	}
}
