//go:build windows || linux

package killswitch

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"verqis-service/internal/retry"
)

type fakeInvisibleSet struct {
	installs int
	releases int
	standing []blockFilter
	refuse   bool
	stuck    bool
}

func (s *fakeInvisibleSet) install(plan []blockFilter) error {
	if s.refuse {
		return errors.New("refused")
	}
	s.installs++
	s.standing = plan
	return nil
}

func (s *fakeInvisibleSet) release() error {
	if s.stuck {
		return errors.New("stuck")
	}
	s.releases++
	s.standing = nil
	return nil
}

// attempts holds what a [setRetry] scheduled, for the test to run.
type attempts struct{ queued []func() }

func (a *attempts) schedule(_ time.Duration, attempt func()) { a.queued = append(a.queued, attempt) }

func (a *attempts) run(t *testing.T) {
	t.Helper()
	if len(a.queued) != 1 {
		t.Fatalf("%d attempts scheduled, want 1", len(a.queued))
	}
	attempt := a.queued[0]
	a.queued = nil
	attempt()
}

var lan = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}

func TestInvisibilityWaitsForBothTheWishAndTheAdapter(t *testing.T) {
	set := &fakeInvisibleSet{}
	invisibility := &Invisibility{set: set}

	invisibility.SetWanted(true)
	if set.standing != nil || invisibility.State() != InvisibilityOff {
		t.Fatal("the set went in with no session")
	}
	invisibility.SessionUp(3, lan)
	if set.standing == nil || invisibility.State() != InvisibilityActive {
		t.Fatal("the set did not go in with the adapter")
	}
	invisibility.SessionDown()
	if set.standing != nil || invisibility.State() != InvisibilityOff {
		t.Error("the set outlived the session")
	}
}

func TestInvisibilityTurnedOffMidSessionComesOff(t *testing.T) {
	set := &fakeInvisibleSet{}
	invisibility := &Invisibility{set: set}
	invisibility.SessionUp(3, lan)
	invisibility.SetWanted(true)

	invisibility.SetWanted(false)
	if set.standing != nil || invisibility.State() != InvisibilityOff {
		t.Error("the set stayed after the wish was taken back")
	}
}

func TestAPortReplacesTheSetAndARepeatDoesNot(t *testing.T) {
	set := &fakeInvisibleSet{}
	invisibility := &Invisibility{set: set}
	invisibility.SetWanted(true)
	invisibility.SessionUp(3, lan)

	invisibility.PermitPorts([]uint16{8080, 8080})
	if set.installs != 2 || count(set.standing, matchLocalPorts) != 1 {
		t.Fatalf("%d installs, %d port permits", set.installs, count(set.standing, matchLocalPorts))
	}
	invisibility.PermitPorts([]uint16{8080})
	if set.installs != 2 {
		t.Errorf("the same port installed the set again: %d installs", set.installs)
	}
	invisibility.PermitPorts(nil)
	if count(set.standing, matchLocalPorts) != 0 {
		t.Error("the port stayed excepted after it was taken back")
	}
}

func TestARefusedInstallIsSaidAndTriedAgain(t *testing.T) {
	set := &fakeInvisibleSet{refuse: true}
	invisibility := &Invisibility{set: set}
	invisibility.SetWanted(true)

	invisibility.SessionUp(3, lan)
	if invisibility.State() != InvisibilityFailed {
		t.Fatalf("a refused install reads %q", invisibility.State())
	}
	set.refuse = false
	invisibility.SessionUp(3, lan)
	if invisibility.State() != InvisibilityActive || set.installs != 1 {
		t.Errorf("the next change did not try again: %q, %d installs", invisibility.State(), set.installs)
	}
}

// A hotel may hand out public addresses, its neighbours are local all the same.
func TestTheNetworksOwnSubnetIsRefusedBesideTheSet(t *testing.T) {
	set := &fakeInvisibleSet{}
	invisibility := &Invisibility{set: set}
	invisibility.SetWanted(true)
	invisibility.SessionUp(3, lan)

	invisibility.StandIn(netip.MustParsePrefix("198.51.100.0/24"))

	if !refuses(set.standing, netip.MustParsePrefix("198.51.100.0/24")) {
		t.Fatal("the network's own public subnet is not refused")
	}
	if got := invisibility.Report().Networks; got != 2 {
		t.Errorf("the report counts %d networks, want 2", got)
	}
	invisibility.StandIn(netip.Prefix{})
	if refuses(set.standing, netip.MustParsePrefix("198.51.100.0/24")) {
		t.Error("the subnet of a network left behind is still refused")
	}
}

func TestASubnetTheSetCoversAddsNothing(t *testing.T) {
	set := &fakeInvisibleSet{}
	invisibility := &Invisibility{set: set}
	invisibility.SetWanted(true)
	invisibility.SessionUp(3, lan)
	installs := set.installs

	invisibility.StandIn(netip.MustParsePrefix("192.168.1.0/24"))

	if set.installs != installs {
		t.Errorf("a subnet inside the set installed it again: %d installs", set.installs)
	}
	if got := invisibility.Report().Networks; got != 1 {
		t.Errorf("the report counts %d networks, want 1", got)
	}
}

func TestTheReportCountsNothingWithoutASession(t *testing.T) {
	invisibility := &Invisibility{set: &fakeInvisibleSet{}}
	invisibility.SetWanted(true)
	invisibility.PermitPorts([]uint16{8421})

	report := invisibility.Report()
	if !report.Wanted || report.State != InvisibilityOff || report.Filters != 0 || report.Ports != 0 {
		t.Errorf("the report reads %+v", report)
	}
}

func refuses(plan []blockFilter, network netip.Prefix) bool {
	for _, filter := range plan {
		if !filter.Permit && filter.Match == matchNetwork && slices.Contains(filter.Networks, network) {
			return true
		}
	}
	return false
}

func TestASetThatWouldNotComeOffIsTakenDownOnTheRetry(t *testing.T) {
	for _, end := range []struct {
		name string
		do   func(*Invisibility)
	}{
		{"turned off", func(invisibility *Invisibility) { invisibility.SetWanted(false) }},
		{"session down", func(invisibility *Invisibility) { invisibility.SessionDown() }},
	} {
		t.Run(end.name, func(t *testing.T) {
			set := &fakeInvisibleSet{}
			retries := &attempts{}
			invisibility := &Invisibility{set: set, retry: setRetry{retry.Paced{Schedule: retries.schedule}}}
			invisibility.SetWanted(true)
			invisibility.SessionUp(3, lan)

			set.stuck = true
			end.do(invisibility)
			if set.standing == nil || invisibility.State() != InvisibilityFailed {
				t.Fatalf("a set that stands reads as %q", invisibility.State())
			}
			set.stuck = false
			retries.run(t)
			if set.standing != nil || invisibility.State() != InvisibilityOff {
				t.Fatalf("the retry left the set standing, %q", invisibility.State())
			}
		})
	}
}

func TestTheRetryKeepsASetWantedAgainMeanwhile(t *testing.T) {
	set := &fakeInvisibleSet{}
	retries := &attempts{}
	invisibility := &Invisibility{set: set, retry: setRetry{retry.Paced{Schedule: retries.schedule}}}
	invisibility.SetWanted(true)
	invisibility.SessionUp(3, lan)
	set.stuck = true
	invisibility.SetWanted(false)
	set.stuck = false

	invisibility.SetWanted(true)
	retries.run(t)

	if set.standing == nil || invisibility.State() != InvisibilityActive {
		t.Fatalf("the late retry took down a set wanted again: %q", invisibility.State())
	}
}
