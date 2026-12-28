package killswitch

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"verqis-service/internal/retry"
)

// fakeNameRule is the name resolution table with one rule, which refuses to
// come off while stuck and to point the next [refusals] times.
type fakeNameRule struct {
	standing []netip.Addr
	stuck    bool
	refusals int
}

func (r *fakeNameRule) point(resolvers []netip.Addr) error {
	if r.refusals > 0 {
		r.refusals--
		return errors.New("access denied")
	}
	r.standing = resolvers
	return nil
}

func (r *fakeNameRule) forget() error {
	if r.stuck {
		return errors.New("the key is in use")
	}
	r.standing = nil
	return nil
}

// useMachineNames puts [rule] behind the machine's name resolution table.
func useMachineNames(t *testing.T, rule nameRule, retries *attempts) {
	t.Helper()
	machineNames.rule = rule
	machineNames.retry = setRetry{retry.Paced{Schedule: retries.schedule}}
	t.Cleanup(func() { machineNames = nameTable{} })
}

var tunnelResolvers = []netip.Addr{netip.MustParseAddr("10.8.1.2")}

func TestANameRuleThatWouldNotComeOffIsTakenOutOnTheRetry(t *testing.T) {
	rule := &fakeNameRule{stuck: true}
	retries := &attempts{}
	useMachineNames(t, rule, retries)
	guard := &DNSGuard{}
	guard.pointNamesLocked(tunnelResolvers)

	guard.Release()
	rule.stuck = false
	retries.run(t)

	if rule.standing != nil {
		t.Errorf("the rule of a session that ended points at %v", rule.standing)
	}
}

func TestTheRetryLeavesTheNameRuleOfTheNextSession(t *testing.T) {
	rule := &fakeNameRule{stuck: true}
	retries := &attempts{}
	useMachineNames(t, rule, retries)
	guard := &DNSGuard{}
	guard.pointNamesLocked(tunnelResolvers)

	guard.Release()
	rule.stuck = false
	next := []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	guard.pointNamesLocked(next)
	retries.run(t)

	if !slices.Equal(rule.standing, next) {
		t.Errorf("the next session's rule points at %v, want %v", rule.standing, next)
	}
}

func TestANameRuleThatWouldNotPointIsTakenOutAndPointedOnTheRetry(t *testing.T) {
	rule := &fakeNameRule{}
	retries := &attempts{}
	useMachineNames(t, rule, retries)
	guard := &DNSGuard{}
	guard.pointNamesLocked(tunnelResolvers)

	rule.refusals = 1
	next := []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	guard.pointNamesLocked(next)
	if rule.standing != nil {
		t.Errorf("with the new rule refused, names still go to %v", rule.standing)
	}
	retries.run(t)

	if !slices.Equal(rule.standing, next) {
		t.Errorf("after the retry the rule points at %v, want %v", rule.standing, next)
	}
}

func TestARuleAnEarlierRunLeftIsTakenOutOnTheRetry(t *testing.T) {
	rule := &fakeNameRule{standing: tunnelResolvers, stuck: true}
	retries := &attempts{}
	useMachineNames(t, rule, retries)

	SweepSessionSets()
	rule.stuck = false
	retries.run(t)

	if rule.standing != nil {
		t.Errorf("the rule an earlier run left points at %v", rule.standing)
	}
}

func TestTheSweepRetryLeavesTheNameRuleOfTheFirstSession(t *testing.T) {
	rule := &fakeNameRule{standing: tunnelResolvers, stuck: true}
	retries := &attempts{}
	useMachineNames(t, rule, retries)

	SweepSessionSets()
	rule.stuck = false
	next := []netip.Addr{netip.MustParseAddr("10.9.0.1")}
	(&DNSGuard{}).pointNamesLocked(next)
	retries.run(t)

	if !slices.Equal(rule.standing, next) {
		t.Errorf("the first session's rule points at %v, want %v", rule.standing, next)
	}
}
