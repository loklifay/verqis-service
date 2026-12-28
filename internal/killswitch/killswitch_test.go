package killswitch

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeFilters struct {
	blocked  int
	released int
	filters  int
	lastLUID uint64
	lastPlan Plan
	lastDNS  []string
	networks []netip.Prefix
	fail     bool

	// standing is what the machine holds.
	standing    Persisted
	stubborn    bool
	standingErr error

	// releaseErr refuses the next release, the set staying where it was.
	releaseErr error

	// beside makes a set beside the driver live only as long as the process.
	beside bool

	// short installs the set and answers what it does not keep.
	short Shortfall

	// boot is the boot-time set the filters say they wrote.
	boot int

	// unheld says what the chosen programs start is no longer held.
	unheld bool

	// wholeMachine holds the machine where the plan names programs, as Linux does.
	wholeMachine bool

	// composition is what the filters say went in.
	composition string

	// session is what stands of a set kept for the process's lifetime.
	session    Persisted
	sessionErr error

	// events records what was done in order.
	events []string
}

func (f *fakeFilters) Block(plan Plan, allowedDNS []string) error {
	if f.fail {
		return errors.New("no")
	}
	f.blocked++
	f.filters = 7
	f.lastPlan = plan
	f.lastLUID = plan.TunnelLUID
	f.lastDNS = allowedDNS
	if f.Installed().Persistent {
		f.standing = Persisted{Filters: f.filters}
	} else {
		f.session = Persisted{Filters: f.filters, Composition: f.composition}
	}
	f.events = append(f.events, "block")
	if f.short != ShortfallNone {
		return &IncompleteError{Shortfall: f.short, Err: errors.New("BFE said no")}
	}
	return nil
}

func (f *fakeFilters) PermitNetworks(networks []netip.Prefix) { f.networks = networks }

func (f *fakeFilters) PermitAnswer(netip.Prefix) error { return nil }

func (f *fakeFilters) ForgetAnswers([]netip.Prefix) {}

func (f *fakeFilters) RetainAnswers([]netip.Prefix) {}

func (f *fakeFilters) Installed() Installed {
	return Installed{
		Filters:     f.filters,
		Session:     f.blocked > f.released,
		Persistent:  f.lastPlan.Persistent && !(f.beside && f.lastPlan.BesideDriver) && f.short != ShortfallService,
		BootTime:    f.boot,
		Unheld:      f.unheld,
		Programs:    f.programs(),
		Composition: f.composition,
	}
}

func (f *fakeFilters) programs() int {
	if f.filters == 0 || f.wholeMachine {
		return 0
	}
	return heldPrograms(f.lastPlan.Chosen, nil)
}

func (f *fakeFilters) Standing() (Persisted, error) { return f.standing, f.standingErr }

func (f *fakeFilters) SessionStanding() (Persisted, bool, error) {
	return f.session, f.blocked > f.released && !f.Installed().Persistent, f.sessionErr
}

func (f *fakeFilters) Release() error {
	f.released++
	f.events = append(f.events, "release")
	if f.releaseErr != nil {
		err := f.releaseErr
		f.releaseErr = nil
		return err
	}
	f.filters = 0
	if !f.stubborn {
		f.standing = Persisted{}
	}
	return nil
}

func TestReportCountsWhatIsInstalled(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.PermitNetworks([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	guard.SetMode(Strict, nil)

	report := guard.Report()
	if report.Mode != Strict || report.State != StateBlocking {
		t.Errorf("the %s mode is %s", report.Mode, report.State)
	}
	if report.Filters == 0 || !report.Session {
		t.Errorf("blocking with %d filters, session %v", report.Filters, report.Session)
	}
	if report.Permitted != 1 {
		t.Errorf("%d local prefixes let through", report.Permitted)
	}

	guard.SetMode(Off, nil)
	if report = guard.Report(); report.Filters != 0 || report.Session {
		t.Errorf("released, and still %d filters, session %v",
			report.Filters, report.Session)
	}
}

// What the service opens for a client leaves as the filters would let a
// program leave: held while they block with no tunnel, through one once it is up.
func TestEgressFollowsTheFiltersAndTheTunnel(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	if egress := guard.Egress(); egress != EgressOpen {
		t.Errorf("with no mode the egress is %d", egress)
	}
	guard.SetMode(Strict, nil)
	if egress := guard.Egress(); egress != EgressShut {
		t.Errorf("the strict mode with no tunnel leaves egress %d", egress)
	}
	guard.TunnelUp(TunnelState{})
	if egress := guard.Egress(); egress != EgressTunnel {
		t.Errorf("with a tunnel up the egress is %d", egress)
	}
	guard.TunnelDown()
	guard.SetMode(Off, nil)
	if egress := guard.Egress(); egress != EgressOpen {
		t.Errorf("released, the egress is %d", egress)
	}
}

// Each move of the egress is heard once, so what the service carries can be
// cut the moment the filters hold.
func TestEveryMoveOfTheEgressIsHeard(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	var heard []Egress
	guard.OnEgress(func() { heard = append(heard, guard.Egress()) })
	guard.SetMode(Strict, nil)
	guard.SetMode(Strict, nil)
	guard.TunnelUp(TunnelState{})
	guard.TunnelDown()
	guard.SetMode(Off, nil)
	want := []Egress{EgressShut, EgressTunnel, EgressShut, EgressOpen}
	if !slices.Equal(heard, want) {
		t.Errorf("heard %v, want %v", heard, want)
	}
}

func TestReportSeparatesTheModeFromWhatWentIn(t *testing.T) {
	filters := &fakeFilters{fail: true}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	report := guard.Report()
	if report.Mode != Strict {
		t.Errorf("the mode is %s", report.Mode)
	}
	if report.State != StateFailed {
		t.Errorf("the state is %s, want %s", report.State, StateFailed)
	}
	if report.Filters != 0 || report.Session {
		t.Errorf("%d filters went in, session %v", report.Filters, report.Session)
	}
}

func TestParseModeFallsBackToOff(t *testing.T) {
	cases := map[string]Mode{
		"strict": Strict,
		"SOFT":   Soft,
		" off ":  Off,
		"":       Off,
		"maybe":  Off,
	}
	for input, want := range cases {
		if got := ParseMode(input); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}

func TestStrictBlocksBeforeThereIsATunnel(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)

	guard.SetMode(Strict, []string{"1.1.1.1"})

	if filters.blocked != 1 {
		t.Fatalf("blocked %d times, want 1", filters.blocked)
	}
	if filters.lastLUID != 0 {
		t.Fatalf("permitted interface %d, want none", filters.lastLUID)
	}
	if len(filters.lastDNS) != 1 || filters.lastDNS[0] != "1.1.1.1" {
		t.Fatalf("allowed DNS %v, want the one that was asked for", filters.lastDNS)
	}
}

func TestATunnelWithItsOwnFiltersTakesOurBlockOff(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.TunnelUp(TunnelState{OwnFilters: true})

	if filters.released != 1 {
		t.Fatalf("released %d times, want 1", filters.released)
	}
	if filters.blocked != 1 {
		t.Fatalf("blocked %d times, want the one from before the tunnel", filters.blocked)
	}
}

func TestATunnelOfOurOwnIsPermittedByName(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.TunnelUp(TunnelState{LUID: 42})

	if filters.lastLUID != 42 {
		t.Fatalf("permitted interface %d, want the tunnel", filters.lastLUID)
	}
	if filters.blocked != 2 {
		t.Fatalf("blocked %d times, want a fresh session for the tunnel", filters.blocked)
	}
}

func TestTheAdapterJoiningTheSessionIsHeldWithIt(t *testing.T) {
	for _, mode := range []Mode{Strict, Soft} {
		filters := &fakeFilters{}
		guard := NewGuard(filters)
		guard.SetMode(mode, nil)

		guard.TunnelUp(TunnelState{LUID: 42, Joining: 43})

		if filters.lastPlan.TunnelLUID != 42 || filters.lastPlan.JoiningLUID != 43 {
			t.Errorf("%s: permitted %d and %d, want the session's and the joining one",
				mode, filters.lastPlan.TunnelLUID, filters.lastPlan.JoiningLUID)
		}
	}
}

func TestStrictBlocksAgainWhenTheTunnelGoesDown(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	guard.TunnelUp(TunnelState{OwnFilters: true})

	guard.TunnelDown()

	if filters.blocked != 2 {
		t.Fatalf("blocked %d times, want a second one after the tunnel went", filters.blocked)
	}
	if filters.lastLUID != 0 {
		t.Fatalf("permitted interface %d after the tunnel went", filters.lastLUID)
	}
}

func TestSoftDoesNothingWithoutATunnel(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)

	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{OwnFilters: true})
	guard.TunnelDown()

	if filters.blocked != 0 {
		t.Fatalf("blocked %d times in soft mode with nothing of ours to permit", filters.blocked)
	}
}

func TestSoftBlocksBesideATunnelOfOurOwn(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)

	guard.TunnelUp(TunnelState{LUID: 7})

	if filters.blocked != 1 || filters.lastLUID != 7 {
		t.Fatalf("blocked %d times on interface %d", filters.blocked, filters.lastLUID)
	}
}

func TestStrictHoldsEverythingUntilTheAdapterIsKnown(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.TunnelUp(TunnelState{})

	if filters.released != 0 {
		t.Fatalf("released %d times while there was nothing to permit yet", filters.released)
	}
	if filters.blocked != 1 || filters.lastLUID != 0 {
		t.Fatalf("blocked %d times on interface %d", filters.blocked, filters.lastLUID)
	}

	guard.TunnelUp(TunnelState{LUID: 9})

	if filters.lastLUID != 9 {
		t.Fatalf("permitted interface %d once the adapter turned up", filters.lastLUID)
	}
}

func TestSoftWaitsForTheAdapterRatherThanBlockingEverything(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)

	guard.TunnelUp(TunnelState{})

	if filters.blocked != 0 {
		t.Fatalf("blocked %d times before there was a tunnel to permit", filters.blocked)
	}

	guard.TunnelUp(TunnelState{LUID: 5})

	if filters.blocked != 1 || filters.lastLUID != 5 {
		t.Fatalf("blocked %d times on interface %d", filters.blocked, filters.lastLUID)
	}
}

func TestASwitchHoldsTheMachineClosedInAnyMode(t *testing.T) {
	for _, mode := range []Mode{Off, Soft} {
		filters := &fakeFilters{}
		guard := NewGuard(filters)
		guard.schedule = func(time.Duration, func()) {}
		guard.SetMode(mode, nil)

		guard.HoldClosed(time.Minute)

		if filters.blocked != 1 || filters.lastLUID != 0 || filters.lastPlan.Persistent {
			t.Fatalf("%s: blocked %d times on interface %d, persistent %v during the switch",
				mode, filters.blocked, filters.lastLUID, filters.lastPlan.Persistent)
		}

		guard.TunnelUp(TunnelState{})

		if filters.released != 0 || filters.lastLUID != 0 {
			t.Fatalf("%s: let go before the next adapter was known", mode)
		}
	}
}

func TestTheNextTunnelTakesTheSwitchHoldOver(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.schedule = func(time.Duration, func()) {}
	guard.SetMode(Off, nil)
	guard.HoldClosed(time.Minute)

	guard.TunnelUp(TunnelState{LUID: 5})

	if filters.released != 1 {
		t.Fatalf("released %d times once the next tunnel was up with the mode off", filters.released)
	}

	guard.TunnelDown()

	if filters.blocked != 1 {
		t.Fatalf("blocked %d times after the switch was over", filters.blocked)
	}
}

func TestASwitchHoldNobodyTakesOverEnds(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	var deadlines []func()
	guard.schedule = func(_ time.Duration, expire func()) { deadlines = append(deadlines, expire) }
	guard.SetMode(Soft, nil)

	guard.HoldClosed(time.Minute)
	guard.ReleaseHold()

	if filters.released != 1 {
		t.Fatalf("released %d times after a start that failed", filters.released)
	}

	guard.HoldClosed(time.Minute)
	deadlines[0]()

	if filters.released != 1 {
		t.Fatal("the first switch's deadline ended the second one")
	}

	deadlines[1]()

	if filters.released != 2 {
		t.Fatalf("released %d times once the deadline ran out", filters.released)
	}
}

func TestTheTunnelGoingDownForgetsWhatItLetPast(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	guard.PermitNetworks([]netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")})

	guard.TunnelDown()

	if len(filters.networks) != 0 {
		t.Fatalf("still letting %v out with no tunnel", filters.networks)
	}
}

func TestFiltersAreReplacedWithoutBeingTakenDownFirst(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.TunnelUp(TunnelState{LUID: 3})

	want := []string{"block", "block"}
	if len(filters.events) != len(want) {
		t.Fatalf("did %v, want %v", filters.events, want)
	}
	for index, event := range want {
		if filters.events[index] != event {
			t.Fatalf("did %v, want %v", filters.events, want)
		}
	}
}

func TestChangingOnlyTheResolversPutsTheFiltersInAgain(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, []string{"1.1.1.1"})

	guard.SetMode(Strict, []string{"9.9.9.9"})

	if filters.blocked != 2 {
		t.Fatalf("blocked %d times, want the new list to have gone in", filters.blocked)
	}
	if len(filters.lastDNS) != 1 || filters.lastDNS[0] != "9.9.9.9" {
		t.Fatalf("allowed DNS %v, want the second list", filters.lastDNS)
	}
}

func TestTheFiltersGoInAgainOnlyForOtherResolverAddresses(t *testing.T) {
	session := func(guard *Guard, addresses ...string) {
		var resolvers []netip.Addr
		for _, address := range addresses {
			resolvers = append(resolvers, netip.MustParseAddr(address))
		}
		guard.PermitResolvers(resolvers)
	}
	for _, test := range []struct {
		name   string
		change func(guard *Guard)
		again  int
	}{
		{"another order", func(guard *Guard) { guard.SetMode(Strict, []string{"9.9.9.9", "1.1.1.1"}) }, 0},
		{"another order of the session's", func(guard *Guard) { session(guard, "192.168.0.1", "1.1.1.1") }, 0},
		{"an address named twice", func(guard *Guard) { guard.SetMode(Strict, []string{"1.1.1.1", "9.9.9.9", "1.1.1.1"}) }, 0},
		{"an address the session still names", func(guard *Guard) { guard.SetMode(Strict, []string{"9.9.9.9"}) }, 0},
		{"an address nothing names", func(guard *Guard) {
			guard.SetMode(Strict, []string{"9.9.9.9"})
			session(guard, "192.168.0.1")
		}, 1},
		{"an address of the session's alone", func(guard *Guard) { session(guard, "1.1.1.1") }, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			filters := &fakeFilters{}
			guard := NewGuard(filters)
			guard.SetMode(Strict, []string{"1.1.1.1", "9.9.9.9"})
			session(guard, "1.1.1.1", "192.168.0.1")
			before := filters.blocked

			test.change(guard)

			if again := filters.blocked - before; again != test.again {
				t.Errorf("the filters went in %d times, want %d", again, test.again)
			}
		})
	}
}

func TestAnotherOrderOfResolversIsHeardAndKept(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	guard.SetMode(Strict, []string{"1.1.1.1", "9.9.9.9"})
	heard := 0
	guard.OnAllowedDNS(func() { heard++ })
	want := []string{"9.9.9.9", "1.1.1.1"}

	guard.SetMode(Strict, want)

	if _, kept := guard.Choice(); heard != 1 || !slices.Equal(kept, want) {
		t.Errorf("heard %d times, kept %v; want once and %v", heard, kept, want)
	}
}

func TestTheFiltersRefusedForOtherResolversAreTriedAgain(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	var retry func()
	guard.schedule = func(_ time.Duration, again func()) { retry = again }
	guard.SetMode(Strict, []string{"1.1.1.1"})
	filters.fail = true
	guard.SetMode(Strict, []string{"9.9.9.9"})
	filters.fail = false

	retry()

	if !slices.Equal(filters.lastDNS, []string{"9.9.9.9"}) {
		t.Errorf("allowed DNS %v, want the second list", filters.lastDNS)
	}
}

func TestASessionsResolversJoinTheExceptions(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, []string{"1.1.1.1"})
	guard.TunnelUp(TunnelState{LUID: 7})

	guard.PermitResolvers([]netip.Addr{netip.MustParseAddr("192.168.0.1")})

	if !slices.Equal(filters.lastDNS, []string{"1.1.1.1", "192.168.0.1"}) {
		t.Fatalf("allowed DNS %v, want the exception and the session's resolver", filters.lastDNS)
	}
}

func TestTheSessionsResolversCloseWithTheTunnel(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	guard.TunnelUp(TunnelState{LUID: 7})
	guard.PermitResolvers([]netip.Addr{netip.MustParseAddr("192.168.0.1")})

	guard.TunnelDown()

	if len(filters.lastDNS) != 0 {
		t.Fatalf("allowed DNS %v after the tunnel went, want none", filters.lastDNS)
	}
}

func TestOffReleasesWhatWasInstalled(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.SetMode(Off, nil)

	if filters.released != 1 {
		t.Fatalf("released %d times, want 1", filters.released)
	}
	if guard.Mode() != Off {
		t.Fatalf("mode %q, want off", guard.Mode())
	}
}

func TestARefusedReleaseSaysTheFiltersStandAndIsTriedAgain(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	var retry func()
	guard.schedule = func(_ time.Duration, again func()) { retry = again }
	guard.SetMode(Strict, nil)
	filters.releaseErr = errors.New("nftables: the transaction was refused")

	guard.SetMode(Off, nil)

	if state := guard.State(); state != StateOrphaned {
		t.Fatalf("the state is %s with the filters still standing, want orphaned", state)
	}
	if retry == nil {
		t.Fatal("no retry was scheduled")
	}

	retry()

	if filters.released != 2 {
		t.Errorf("released %d times, want the retry to take them off", filters.released)
	}
	if state := guard.State(); state != StateOff {
		t.Errorf("the state is %s after the release went through, want off", state)
	}
}

func TestAStrictModeChosenBeforeTheRetryKeepsItsSet(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	var retry func()
	guard.schedule = func(_ time.Duration, again func()) { retry = again }
	guard.SetMode(Strict, nil)
	filters.releaseErr = errors.New("nftables: the transaction was refused")
	guard.SetMode(Off, nil)

	guard.SetMode(Strict, nil)
	retry()

	if filters.released != 1 {
		t.Errorf("released %d times, want the late retry to take nothing down", filters.released)
	}
	if state := guard.State(); state != StateBlocking {
		t.Errorf("the state is %s, want the strict set in place", state)
	}
}

func TestTheSamePlanIsNotReinstalled(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)

	guard.SetMode(Strict, nil)
	guard.SetMode(Strict, nil)
	guard.TunnelDown()

	if filters.blocked != 1 {
		t.Fatalf("blocked %d times, want 1", filters.blocked)
	}
}

func TestFiltersThatWouldNotInstallAreNotRemembered(t *testing.T) {
	filters := &fakeFilters{fail: true}
	guard := NewGuard(filters)

	guard.SetMode(Strict, nil)
	filters.fail = false
	guard.SetMode(Strict, nil)

	if filters.blocked != 1 {
		t.Fatalf("blocked %d times, want the retry to have gone through", filters.blocked)
	}
}

func TestStoppingTheServiceTakesTheSoftFiltersDown(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 4})

	guard.Stop()

	if filters.released != 1 || guard.Mode() != Off {
		t.Fatalf("released %d times, mode %q", filters.released, guard.Mode())
	}
}

func TestStoppingTheServiceLeavesTheStrictFiltersStanding(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.Stop()

	if filters.released != 0 {
		t.Fatalf("released %d times, want the filters left where they are", filters.released)
	}
	if filters.standing.Total() == 0 {
		t.Fatal("nothing is standing, so nothing survived the service")
	}
}

func TestATrialBlocksTheMachineInASetThatGoesWithTheService(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)

	guard.Try([]string{"1.1.1.1"}, nil)

	if !filters.lastPlan.Blocking || filters.lastPlan.Persistent {
		t.Fatalf("the trial installed %+v, want a block that is not persistent", filters.lastPlan)
	}
	if guard.State() != StateBlocking {
		t.Errorf("state = %q, want %q", guard.State(), StateBlocking)
	}

	guard.Stop()

	if filters.released != 1 || guard.Mode() != Off {
		t.Errorf("released %d times, mode %q once the service stopped", filters.released, guard.Mode())
	}
}

func TestATrialConfirmedSwapsTheSetsWithNoGap(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.Try(nil, nil)

	guard.SetChoice(Strict, nil, nil)

	if !filters.lastPlan.Persistent || filters.released != 0 {
		t.Errorf("persistent %v, released %d times", filters.lastPlan.Persistent, filters.released)
	}
}

func TestStoppingTheServiceClosesTheMachineTheTunnelWasClosing(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	guard.TunnelUp(TunnelState{LUID: 4, OwnFilters: true})
	if filters.standing.Total() != 0 {
		t.Fatal("the tunnel of its own filters left a set of ours standing")
	}

	guard.Stop()

	if !filters.lastPlan.Persistent || !filters.lastPlan.Blocking {
		t.Fatalf("the set installed on the way out is %+v", filters.lastPlan)
	}
	if filters.lastPlan.TunnelLUID != 0 {
		t.Errorf("the set permits interface %d, want the tunnel that is going away permitted by nothing",
			filters.lastPlan.TunnelLUID)
	}
	if filters.standing.Total() == 0 {
		t.Fatal("nothing is standing, so nothing survived the service")
	}
}

func TestStoppingTheServiceClosesTheMachineTheDriversSessionWasClosing(t *testing.T) {
	filters := &fakeFilters{beside: true}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	guard.TunnelUp(TunnelState{LUID: 4, Apps: AppSplit{Driver: true}})
	if !filters.lastPlan.BesideDriver {
		t.Fatalf("the strict set is %+v, want it beside the driver", filters.lastPlan)
	}

	guard.Stop()

	if !filters.lastPlan.Persistent || filters.lastPlan.BesideDriver ||
		filters.lastPlan.TunnelLUID != 0 {
		t.Fatalf("the set installed on the way out is %+v, want our own with no tunnel",
			filters.lastPlan)
	}
}

func TestRestoringTheStrictModeReplacesWhatWasAlreadyStanding(t *testing.T) {
	filters := &fakeFilters{standing: Persisted{Filters: 31}}
	guard := NewGuard(filters)

	guard.Restore(Strict, []string{"1.1.1.1"}, nil)

	if filters.blocked != 1 {
		t.Fatalf("blocked %d times, want the standing set replaced once", filters.blocked)
	}
	if !filters.lastPlan.Persistent {
		t.Error("the restored strict set does not outlive this process")
	}
	if guard.State() != StateBlocking {
		t.Errorf("the state is %s, want %s", guard.State(), StateBlocking)
	}
}

func TestRestoringTheSoftModeTakesDownAPersistentSet(t *testing.T) {
	filters := &fakeFilters{standing: Persisted{Filters: 31}}
	guard := NewGuard(filters)

	guard.Restore(Soft, nil, nil)

	if filters.standing.Total() != 0 {
		t.Fatalf("%d filters still stand under the soft mode", filters.standing.Total())
	}
	if guard.State() == StateOrphaned {
		t.Error("a set that came off is reported as orphaned")
	}
}

func TestASoftModeOverASetThatWouldNotComeOffReportsOrphaned(t *testing.T) {
	filters := &fakeFilters{standing: Persisted{Filters: 31}, stubborn: true}
	guard := NewGuard(filters)

	guard.Restore(Soft, nil, nil)
	guard.TunnelUp(TunnelState{LUID: 4})

	if guard.State() != StateOrphaned {
		t.Errorf("the state is %s, want %s", guard.State(), StateOrphaned)
	}
}

func TestASwitchedOffSetIsNotReportedAsHavingBlocked(t *testing.T) {
	note := restoreNote(Strict, Persisted{Filters: 62, Disabled: 62})

	for _, wanted := range []string{"switched off", "since this machine booted", "automatically"} {
		if !strings.Contains(note, wanted) {
			t.Errorf("the line says %q, and does not mention %q", note, wanted)
		}
	}
}

func TestWhatAServiceStartSaysAboutWhatItFound(t *testing.T) {
	cases := []struct {
		name     string
		mode     Mode
		standing Persisted
		wanted   string
	}{
		{"nothing was standing", Strict, Persisted{}, "the machine was open"},
		{"the set survived", Strict, Persisted{Filters: 62, BootTime: 58}, "already standing"},
		{"the set was switched off", Strict, Persisted{Filters: 62, Disabled: 62}, "switched off"},
		{"nobody asked for them", Off, Persisted{Filters: 62}, "no mode asks for them"},
		{"the soft mode does not keep them", Soft, Persisted{Filters: 62}, "does not keep them"},
		// The ordinary start says nothing.
		{"nothing chosen and nothing standing", Off, Persisted{}, ""},
	}
	for _, wanted := range cases {
		note := restoreNote(wanted.mode, wanted.standing)
		if wanted.wanted == "" {
			if note != "" {
				t.Errorf("%s: says %q, want silence", wanted.name, note)
			}
			continue
		}
		if !strings.Contains(note, wanted.wanted) {
			t.Errorf("%s: the line is %q, want it to mention %q",
				wanted.name, note, wanted.wanted)
		}
	}
}

func TestFiltersStandingWithNoModeAreTakenDown(t *testing.T) {
	filters := &fakeFilters{standing: Persisted{Filters: 31}}
	guard := NewGuard(filters)

	guard.Restore(Off, nil, nil)

	if filters.released != 1 {
		t.Fatalf("released %d times, want the orphans taken down", filters.released)
	}
	if guard.State() != StateOff {
		t.Errorf("the state is %s, want %s", guard.State(), StateOff)
	}
}

func TestOrphansThatWillNotComeOffAreReported(t *testing.T) {
	filters := &fakeFilters{standing: Persisted{Filters: 31}, stubborn: true}
	guard := NewGuard(filters)

	guard.Restore(Off, nil, nil)

	if guard.State() != StateOrphaned {
		t.Fatalf("the state is %s, want %s", guard.State(), StateOrphaned)
	}
	if report := guard.Report(); report.Mode != Off || report.State != StateOrphaned {
		t.Errorf("the %s mode reports %s", report.Mode, report.State)
	}
}

// A release whose result could not be counted is not said to have worked, and
// the count is taken again until it reads.
func TestAReleaseThatCouldNotBeCountedIsNotSaidToHaveWorked(t *testing.T) {
	filters := &fakeFilters{stubborn: true}
	guard := NewGuard(filters)
	var waits []time.Duration
	var recount func()
	guard.schedule = func(wait time.Duration, again func()) {
		waits = append(waits, wait)
		recount = again
	}
	guard.SetMode(Strict, nil)

	filters.standingErr = errors.New("BFE is not running")
	guard.SetMode(Off, nil)
	if guard.State() != StateOrphaned {
		t.Fatalf("the state is %s, want %s", guard.State(), StateOrphaned)
	}
	recount()
	if guard.State() != StateOrphaned {
		t.Fatalf("after a second unread count the state is %s", guard.State())
	}

	filters.standingErr = nil
	recount()
	if guard.State() != StateOrphaned {
		t.Errorf("the set still standing reads %s", guard.State())
	}
	filters.stubborn = false
	guard.SetMode(Strict, nil)
	guard.SetMode(Off, nil)
	if guard.State() != StateOff {
		t.Errorf("a release that counted nothing reads %s", guard.State())
	}
	if !slices.Equal(waits, []time.Duration{time.Second, 2 * time.Second}) {
		t.Errorf("the counts were paced %v, want each wait twice the one before", waits)
	}
}

// A start that could not count what stands takes it down once a count reads,
// unless the strict mode has been chosen since.
func TestAStartThatCouldNotCountTakesDownWhatAnotherCountFinds(t *testing.T) {
	for _, later := range []struct {
		name     string
		standing Persisted
		mode     Mode
		released int
		state    State
	}{
		{name: "filters standing", standing: Persisted{Filters: 7}, mode: Off, released: 1, state: StateOff},
		{name: "nothing standing", mode: Off, state: StateOff},
		{name: "strict chosen since", standing: Persisted{Filters: 7}, mode: Strict, state: StateBlocking},
	} {
		t.Run(later.name, func(t *testing.T) {
			filters := &fakeFilters{standingErr: errors.New("BFE is not running")}
			guard := NewGuard(filters)
			var waits []time.Duration
			var recount func()
			guard.schedule = func(wait time.Duration, again func()) {
				waits = append(waits, wait)
				recount = again
			}

			guard.Restore(Off, nil, nil)
			if guard.State() != StateOrphaned || recount == nil {
				t.Fatalf("the state is %s with no count scheduled, want %s until a count reads",
					guard.State(), StateOrphaned)
			}
			recount()
			if !slices.Equal(waits, []time.Duration{time.Second, 2 * time.Second}) {
				t.Fatalf("the counts were paced %v, want each wait twice the one before", waits)
			}

			filters.standingErr = nil
			filters.standing = later.standing
			guard.SetMode(later.mode, nil)
			released := filters.released
			recount()

			if filters.released-released != later.released {
				t.Errorf("released %d times, want %d", filters.released-released, later.released)
			}
			if guard.State() != later.state {
				t.Errorf("the state is %s, want %s", guard.State(), later.state)
			}
		})
	}
}

func TestAModeThatCouldNotBeReadKeepsWhatStands(t *testing.T) {
	for _, standing := range []struct {
		name string
		err  error
	}{
		{name: "counted"},
		{name: "not counted", err: errors.New("BFE is not running")},
	} {
		t.Run(standing.name, func(t *testing.T) {
			filters := &fakeFilters{standing: Persisted{Filters: 31}, standingErr: standing.err}
			guard := NewGuard(filters)

			guard.RestoreUnread()

			if filters.released != 0 || filters.blocked != 0 {
				t.Fatalf("released %d and blocked %d times, want the standing set left alone",
					filters.released, filters.blocked)
			}
			if report := guard.Report(); report.Mode != Off || report.State != StateKept {
				t.Errorf("the %s mode reports %s, want %s", report.Mode, report.State, StateKept)
			}
		})
	}
}

func TestAModeThatCouldNotBeReadOverNothingStandingIsOff(t *testing.T) {
	guard := NewGuard(&fakeFilters{})

	guard.RestoreUnread()

	if guard.State() != StateOff {
		t.Errorf("the state is %s, want %s: nothing stands to protect anyone", guard.State(), StateOff)
	}
}

func TestTheModeChosenAfterAnUnreadOneDecidesTheKeptSet(t *testing.T) {
	for _, chosen := range []struct {
		mode     Mode
		released int
		blocked  int
		state    State
	}{
		{mode: Off, released: 1, state: StateOff},
		{mode: Soft, released: 1, state: StateWaiting},
		{mode: Strict, blocked: 1, state: StateBlocking},
	} {
		t.Run(string(chosen.mode), func(t *testing.T) {
			filters := &fakeFilters{standing: Persisted{Filters: 31}}
			guard := NewGuard(filters)
			guard.RestoreUnread()

			guard.SetMode(chosen.mode, nil)

			if filters.released != chosen.released || filters.blocked != chosen.blocked {
				t.Errorf("released %d and blocked %d times, want %d and %d",
					filters.released, filters.blocked, chosen.released, chosen.blocked)
			}
			if guard.State() != chosen.state {
				t.Errorf("the state is %s, want %s", guard.State(), chosen.state)
			}
		})
	}
}

func TestTurningTheStrictModeOffThatLeavesFiltersIsReported(t *testing.T) {
	filters := &fakeFilters{stubborn: true}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.SetMode(Off, nil)

	if guard.State() != StateOrphaned {
		t.Fatalf("the state is %s, want %s", guard.State(), StateOrphaned)
	}
}

func TestOnlyTheStrictModeOutlivesTheProcess(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)

	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 4})
	if filters.lastPlan.Persistent {
		t.Error("the soft mode installed a set that outlives the process")
	}

	guard.SetMode(Strict, nil)
	if !filters.lastPlan.Persistent {
		t.Error("the strict mode installed a set that goes with the process")
	}
}

// countingFilters notices two goroutines inside the filters at once.
type countingFilters struct {
	inside     atomic.Int32
	overlapped atomic.Bool
	blocked    atomic.Int32
}

func (f *countingFilters) enter() {
	if f.inside.Add(1) != 1 {
		f.overlapped.Store(true)
	}
	// Wide enough for a second goroutine to walk in if nothing stops it.
	time.Sleep(time.Millisecond)
	f.inside.Add(-1)
}

func (f *countingFilters) Block(Plan, []string) error {
	f.enter()
	f.blocked.Add(1)
	return nil
}

func (f *countingFilters) PermitNetworks([]netip.Prefix) { f.enter() }

func (f *countingFilters) PermitAnswer(netip.Prefix) error { return nil }

func (f *countingFilters) ForgetAnswers([]netip.Prefix) {}

func (f *countingFilters) RetainAnswers([]netip.Prefix) {}

func (f *countingFilters) Installed() Installed { return Installed{} }

func (f *countingFilters) Standing() (Persisted, error) { return Persisted{}, nil }

func (f *countingFilters) SessionStanding() (Persisted, bool, error) {
	return Persisted{}, false, nil
}

func (f *countingFilters) Release() error {
	f.enter()
	return nil
}

func TestFiltersAreNeverTouchedByTwoGoroutines(t *testing.T) {
	filters := &countingFilters{}
	guard := NewGuard(filters)

	var storm sync.WaitGroup
	for worker := range 8 {
		storm.Add(1)
		go func() {
			defer storm.Done()
			for round := range 20 {
				switch (worker + round) % 4 {
				case 0:
					guard.SetMode(Strict, []string{"1.1.1.1"})
				case 1:
					guard.SetMode(Off, nil)
				case 2:
					guard.TunnelUp(TunnelState{LUID: uint64(round + 1)})
				case 3:
					guard.TunnelDown()
				}
			}
		}()
	}
	storm.Wait()

	if filters.overlapped.Load() {
		t.Error("two goroutines were inside the filters at once")
	}
	if filters.blocked.Load() == 0 {
		t.Fatal("nothing was ever installed, so nothing was proven")
	}

	guard.TunnelDown()
	guard.SetMode(Strict, nil)
	if plan := guard.applied; !plan.Blocking || plan.TunnelLUID != 0 {
		t.Errorf("ended with %+v, want everything blocked and no tunnel", plan)
	}
}

func TestAnIncludingSessionHoldsOnlyItsChosenPrograms(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)

	guard.TunnelUp(TunnelState{LUID: 7, Apps: AppSplit{
		Chosen: []string{`C:\App\app.exe`},
		Driver: true,
	}})

	if len(filters.lastPlan.Chosen) != 1 || filters.lastPlan.TunnelLUID != 7 {
		t.Fatalf("plan %+v, want the one program held beside the tunnel", filters.lastPlan)
	}
	if filters.lastPlan.BesideDriver {
		t.Error("a set naming its programs was put beside the driver")
	}
}

func TestStrictWithoutATunnelHoldsTheClientsChosenPrograms(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetChosen([]string{`C:\App\app.exe`})

	guard.SetMode(Strict, nil)

	if !filters.lastPlan.Persistent || len(filters.lastPlan.Chosen) != 1 {
		t.Fatalf("plan %+v, want the program held past this process", filters.lastPlan)
	}
}

func TestAnExcludingSessionBlocksBesideTheDriver(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.TunnelUp(TunnelState{LUID: 4, Apps: AppSplit{Driver: true}})

	if !filters.lastPlan.BesideDriver || len(filters.lastPlan.Chosen) != 0 {
		t.Fatalf("plan %+v, want the machine blocked beside the driver", filters.lastPlan)
	}
}

func TestAnotherChosenListReinstallsTheStrictSet(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.SetChosen([]string{`C:\App\app.exe`})
	guard.SetChosen([]string{`C:\App\app.exe`})
	guard.SetChosen([]string{`C:\Games\game.exe`})

	if filters.blocked != 3 {
		t.Fatalf("blocked %d times, want the machine and then each distinct list", filters.blocked)
	}
	if filters.lastPlan.Chosen[0] != `C:\Games\game.exe` {
		t.Fatalf("held %v, want the last list", filters.lastPlan.Chosen)
	}
}

// The list names a folder, so a program it gains changes the set and not the
// plan.
func TestAChosenFolderThatGainedAProgramReinstallsTheSameList(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	guard.SetChosen([]string{`C:\Games\`})

	guard.ProgramsMoved()

	if filters.blocked != 3 {
		t.Fatalf("blocked %d times, want the folder's set put in again", filters.blocked)
	}
}

func TestProgramsMovingWhileOffInstallsNothing(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetChosen([]string{`C:\Games\`})

	guard.ProgramsMoved()

	if filters.blocked != 0 {
		t.Fatalf("blocked %d times with the kill switch off", filters.blocked)
	}
}

func TestABootTimeSetThatWouldNotGoInIsTriedAgainOverTheStandingOne(t *testing.T) {
	filters := &fakeFilters{short: ShortfallBootTime}
	guard := NewGuard(filters)
	var retry func()
	guard.schedule = func(_ time.Duration, again func()) { retry = again }

	guard.SetMode(Strict, nil)

	report := guard.Report()
	if report.State != StateBlocking || report.Shortfall != ShortfallBootTime {
		t.Fatalf("the state is %s short of %q, want blocking short of the boot-time set",
			report.State, report.Shortfall)
	}
	if retry == nil {
		t.Fatal("no retry was scheduled")
	}

	filters.short = ShortfallNone
	retry()

	if report = guard.Report(); report.Shortfall != ShortfallNone {
		t.Errorf("still short of %q after the retry went through", report.Shortfall)
	}
	if !slices.Equal(filters.events, []string{"block", "block"}) {
		t.Errorf("did %v, want the set replaced from the inside", filters.events)
	}
}

func TestChildrenThatCouldNotBeHeldAreSaidAndTriedAgain(t *testing.T) {
	filters := &fakeFilters{short: ShortfallChildren}
	guard := NewGuard(filters)
	var retry func()
	guard.schedule = func(_ time.Duration, again func()) { retry = again }

	guard.SetChoice(Strict, nil, []string{`C:\App\app.exe`})

	if report := guard.Report(); report.State != StateBlocking || report.Shortfall != ShortfallChildren {
		t.Fatalf("the state is %s short of %q, want blocking short of the children",
			report.State, report.Shortfall)
	}
	if retry == nil {
		t.Fatal("no retry was scheduled")
	}

	filters.short = ShortfallNone
	retry()

	if shortfall := guard.Shortfall(); shortfall != ShortfallNone {
		t.Errorf("still short of %q after the retry went through", shortfall)
	}
}

func TestChildrenWithNoDriverToHoldThemAreSaidAndNotRetried(t *testing.T) {
	filters := &fakeFilters{short: ShortfallNoDriver}
	guard := NewGuard(filters)
	scheduled := false
	guard.schedule = func(time.Duration, func()) { scheduled = true }

	guard.SetChoice(Strict, nil, []string{`C:\App\app.exe`})

	if report := guard.Report(); report.State != StateBlocking || report.Shortfall != ShortfallNoDriver {
		t.Errorf("the state is %s short of %q", report.State, report.Shortfall)
	}
	if scheduled {
		t.Error("a retry was scheduled, and no retry installs a driver")
	}
}

func TestASetThatGoesWithTheServiceIsSaidAndNotRetried(t *testing.T) {
	filters := &fakeFilters{short: ShortfallService}
	guard := NewGuard(filters)
	scheduled := false
	guard.schedule = func(time.Duration, func()) { scheduled = true }

	guard.SetMode(Strict, nil)

	if report := guard.Report(); report.State != StateBlocking ||
		report.Shortfall != ShortfallService {
		t.Errorf("the state is %s short of %q", report.State, report.Shortfall)
	}
	if scheduled {
		t.Error("a retry was scheduled, and none can make the sublayer persistent before a boot")
	}

	guard.SetMode(Off, nil)
	if shortfall := guard.Shortfall(); shortfall != ShortfallNone {
		t.Errorf("off, and still short of %q", shortfall)
	}
}

func TestARefusedInstallIsTriedAgainByItself(t *testing.T) {
	filters := &fakeFilters{fail: true}
	guard := NewGuard(filters)
	var waits []time.Duration
	var retry func()
	guard.schedule = func(wait time.Duration, again func()) {
		waits = append(waits, wait)
		retry = again
	}

	guard.SetMode(Strict, nil)
	retry()
	filters.fail = false
	retry()

	if !slices.Equal(waits, []time.Duration{time.Second, 2 * time.Second}) {
		t.Errorf("the tries were paced %v, want each wait twice the one before", waits)
	}
	if filters.blocked != 1 || guard.Report().State != StateBlocking {
		t.Fatalf("blocked %d times, state %s, want the retry to have gone through",
			filters.blocked, guard.Report().State)
	}
}

func TestARefusedChangeLeavesTheSetBeforeItBlocking(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	var retry func()
	guard.schedule = func(_ time.Duration, again func()) { retry = again }
	guard.SetMode(Strict, nil)

	filters.fail = true
	guard.SetMode(Strict, []string{"1.1.1.1"})

	if report := guard.Report(); report.State != StateBlocking || report.Shortfall != ShortfallOutdated {
		t.Errorf("state %s, short of %q; want %s, short of %q",
			report.State, report.Shortfall, StateBlocking, ShortfallOutdated)
	}
	filters.fail = false
	retry()
	if report := guard.Report(); report.State != StateBlocking || report.Shortfall != ShortfallNone {
		t.Errorf("after the retry: state %s, short of %q", report.State, report.Shortfall)
	}
	if !slices.Equal(filters.lastDNS, []string{"1.1.1.1"}) {
		t.Errorf("the retry installed resolvers %v", filters.lastDNS)
	}
}

func TestAStrictSetMissingFiltersIsInstalledAgain(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	filters.standing = Persisted{Filters: 2}

	guard.Verify()

	if filters.blocked != 2 {
		t.Fatalf("blocked %d times, want the set installed again", filters.blocked)
	}
	if guard.State() != StateBlocking {
		t.Errorf("the state is %s, want %s", guard.State(), StateBlocking)
	}
}

func TestASoftSetMissingFiltersIsInstalledAgain(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 7})
	filters.session = Persisted{Filters: 2}

	guard.Verify()

	if filters.blocked != 2 || filters.lastLUID != 7 {
		t.Fatalf("blocked %d times on interface %d, want the set installed again", filters.blocked, filters.lastLUID)
	}
	if filters.released != 0 {
		t.Errorf("released %d times: the set came down before the new one went in", filters.released)
	}
}

func TestAStrictSetKeptForTheServiceMissingFiltersIsInstalledAgain(t *testing.T) {
	filters := &fakeFilters{short: ShortfallService}
	guard := NewGuard(filters)
	guard.schedule = func(time.Duration, func()) {}
	guard.SetMode(Strict, nil)
	filters.session = Persisted{Filters: 2}

	guard.Verify()

	if filters.blocked != 2 {
		t.Fatalf("blocked %d times, want the set installed again", filters.blocked)
	}
	if report := guard.Report(); report.Shortfall != ShortfallService {
		t.Errorf("installed again, and short of %q", report.Shortfall)
	}
}

// A block swapped for a permit leaves a soft set's count as it was.
func TestASoftSetThatDecidesOtherwiseIsInstalledAgainOnce(t *testing.T) {
	filters := &fakeFilters{composition: "installed"}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 7})

	guard.Verify()
	if filters.blocked != 1 {
		t.Fatalf("blocked %d times with the set standing as installed", filters.blocked)
	}

	filters.session = Persisted{Filters: 7, Composition: "swapped"}
	guard.Verify()
	if filters.blocked != 2 || filters.lastLUID != 7 {
		t.Fatalf("blocked %d times on interface %d; a set that decides otherwise was left standing",
			filters.blocked, filters.lastLUID)
	}

	filters.session = Persisted{Filters: 7, Composition: "swapped"}
	guard.Verify()
	if filters.blocked != 2 {
		t.Errorf("blocked %d times; the same reading after a reinstall went round again", filters.blocked)
	}
}

func TestASoftSetThatCouldNotBeCountedIsLeftAndSaid(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 7})
	filters.session = Persisted{}
	filters.sessionErr = errors.New("FwpmFilterEnum0: access denied")

	guard.Verify()

	if filters.blocked != 1 {
		t.Errorf("blocked %d times on a count that could not be read", filters.blocked)
	}
	if report := guard.Report(); report.Unread != 1 {
		t.Errorf("%d unread checks reported, want 1", report.Unread)
	}
}

func TestASoftSetWithoutATunnelIsNotPutBack(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 7})
	guard.TunnelDown()
	filters.session = Persisted{}

	guard.Verify()

	if filters.blocked != 1 {
		t.Errorf("blocked %d times with no session to keep", filters.blocked)
	}
}

// Both the whole check and the cheap one between its rounds see a hold the
// driver dropped.
var holdChecks = []struct {
	name  string
	check func(*Guard)
}{
	{name: "verify", check: (*Guard).Verify},
	{name: "hold", check: (*Guard).VerifyHold},
}

func TestChildrenNoLongerHeldAreHeldAgain(t *testing.T) {
	for _, checked := range holdChecks {
		t.Run(checked.name, func(t *testing.T) {
			filters := &fakeFilters{}
			guard := NewGuard(filters)
			guard.SetChoice(Strict, nil, []string{`C:\App\app.exe`})
			filters.unheld = true

			checked.check(guard)

			if filters.blocked != 2 {
				t.Fatalf("blocked %d times, want the set and its children held again", filters.blocked)
			}
		})
	}
}

func TestChildrenAlreadyBeingTriedAgainAreLeftToTheRetry(t *testing.T) {
	for _, checked := range holdChecks {
		t.Run(checked.name, func(t *testing.T) {
			filters := &fakeFilters{short: ShortfallChildren, unheld: true}
			guard := NewGuard(filters)
			guard.schedule = func(time.Duration, func()) {}
			guard.SetChoice(Strict, nil, []string{`C:\App\app.exe`})

			checked.check(guard)

			if filters.blocked != 1 {
				t.Errorf("blocked %d times, want the pending retry left to do it", filters.blocked)
			}
		})
	}
}

func TestTheCheckOfTheHoldLeavesMissingFiltersToTheWholeCheck(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetChoice(Strict, nil, []string{`C:\App\app.exe`})
	filters.standing = Persisted{Filters: 2}

	guard.VerifyHold()

	if filters.blocked != 1 {
		t.Errorf("blocked %d times, want the standing set not counted", filters.blocked)
	}
}

func TestAWholeStrictSetIsLeftAlone(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	guard.Verify()

	if filters.blocked != 1 {
		t.Errorf("blocked %d times, want the set left as it stands", filters.blocked)
	}
}

func TestFiltersBFESwitchedOffAreNotInstalledOverAndOver(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	filters.standing = Persisted{Filters: 7, Disabled: 7}

	guard.Verify()

	if filters.blocked != 1 {
		t.Errorf("blocked %d times; a set BFE switched off comes back the same way", filters.blocked)
	}
	if guard.State() != StateSwitchedOff || guard.Report().State != StateSwitchedOff {
		t.Errorf("the state is %s, want %s", guard.State(), StateSwitchedOff)
	}

	filters.standing = Persisted{Filters: 7}
	guard.Verify()

	if guard.State() != StateBlocking {
		t.Errorf("the state is %s once the filters act again, want %s", guard.State(), StateBlocking)
	}
}

func TestTheProgramsCountedAreThoseTheSetHolds(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)

	guard.SetChoice(Strict, nil, []string{`C:\App\app.exe`, `C:\Chat\chat.exe`, `C:\App\app.exe`})
	if programs := guard.Programs(); programs != 2 {
		t.Errorf("the set holds %d programs, want the two chosen", programs)
	}

	guard.TunnelUp(TunnelState{LUID: 7})
	if programs := guard.Programs(); programs != 0 {
		t.Errorf("a set beside a tunnel without a list holds %d programs, want the whole machine", programs)
	}

	guard.TunnelDown()
	guard.SetMode(Off, nil)
	if programs := guard.Programs(); programs != 0 {
		t.Errorf("no set holds %d programs", programs)
	}
}

// A program WFP could not name has no filter, and one named twice is one.
func TestAProgramWithoutANameIsNotCountedAsHeld(t *testing.T) {
	chosen := []string{"/opt/app/app", "/opt/chat/chat", "/opt/app/app"}
	if held := heldPrograms(chosen, []string{"/opt/chat/chat"}); held != 1 {
		t.Errorf("%d programs held, want the one named", held)
	}
}

func TestWhomAnInstalledSetBlocksIsSaidWithBothCounts(t *testing.T) {
	entries := []string{"/opt/app/app", "/opt/games/"}
	cases := []struct {
		name      string
		wanted    Plan
		installed Installed
		note      string
	}{
		{"the whole machine", Plan{}, Installed{},
			"kill switch: the whole machine blocked, no tunnel permitted"},
		{"the whole machine beside a tunnel", Plan{TunnelLUID: 7}, Installed{},
			"kill switch: the whole machine blocked, beside the tunnel"},
		{"programs nobody could track", Plan{Chosen: entries}, Installed{},
			"kill switch: the whole machine blocked, no tunnel permitted: " +
				"the programs of the 2 chosen entries could not be told apart"},
		{"a folder and an unnamed program", Plan{Chosen: entries, TunnelLUID: 7},
			Installed{Programs: 14, Unnamed: entries[:1]},
			"kill switch: 14 programs of the 2 chosen entries blocked, beside the tunnel, 1 could not be named"},
	}
	for _, wanted := range cases {
		if note := reachNote(wanted.wanted, wanted.installed); note != wanted.note {
			t.Errorf("%s: the line is %q, want %q", wanted.name, note, wanted.note)
		}
	}
}

// A retry that could not tell the programs apart widens the set with nothing
// else moving, and the window still hears of it.
func TestASetWidenedByARetrySaysSo(t *testing.T) {
	filters := &fakeFilters{short: ShortfallChildren}
	guard := NewGuard(filters)
	var retry func()
	guard.schedule = func(_ time.Duration, again func()) { retry = again }
	guard.SetChoice(Strict, nil, []string{`C:\App\app.exe`})
	heard := 0
	guard.OnChange(func() { heard++ })

	filters.wholeMachine = true
	retry()

	if programs := guard.Programs(); programs != 0 || heard != 1 {
		t.Errorf("after widening the set holds %d programs, heard %d times", programs, heard)
	}
}

// No tunnel event follows a check, so the window hears of it from the guard.
func TestACheckThatMovesTheStateSaysSoOnce(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	heard := 0
	guard.OnChange(func() { heard++ })

	guard.Verify()
	filters.standing = Persisted{Filters: 7, Disabled: 7}
	guard.Verify()
	guard.Verify()

	if heard != 1 {
		t.Errorf("heard %d times once BFE switched the set off, want once", heard)
	}

	filters.standing = Persisted{Filters: 7}
	guard.Verify()

	if heard != 2 || guard.State() != StateBlocking {
		t.Errorf("heard %d times, the state %s, once the filters act again", heard, guard.State())
	}
}

// A set that could not be read is still taken as standing, but the report says
// since when nothing confirmed it and how many checks in a row failed.
func TestTheReportSaysWhenTheStandingSetWasLastConfirmed(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	if !guard.Report().VerifiedAt.IsZero() {
		t.Fatal("a set never checked reads as confirmed")
	}

	guard.Verify()
	confirmed := guard.Report().VerifiedAt
	if confirmed.IsZero() {
		t.Fatal("a check that read the set did not confirm it")
	}

	filters.standingErr = errors.New("access denied")
	guard.Verify()
	guard.Verify()
	report := guard.Report()
	if report.Unread != 2 || !report.VerifiedAt.Equal(confirmed) {
		t.Errorf("unread %d, confirmed at %v; want 2 and the earlier confirmation kept",
			report.Unread, report.VerifiedAt)
	}
	if report.State != StateBlocking {
		t.Errorf("the state is %s, want a set that could not be read still taken as %s",
			report.State, StateBlocking)
	}

	filters.standingErr = nil
	guard.Verify()
	if guard.Report().Unread != 0 {
		t.Error("a check that read the set again kept counting failures")
	}

	guard.SetMode(Off, nil)
	if report := guard.Report(); report.Unread != 0 || !report.VerifiedAt.IsZero() {
		t.Error("a released set is still said to be confirmed")
	}
}

// BFE switches off only what is meant to outlive the service. A session's set
// that replaced it is not the set seen switched off.
func TestASessionSetIsNotTakenForTheSetBFESwitchedOff(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	filters.standing = Persisted{Filters: 7, Disabled: 7}
	guard.Verify()

	guard.SetMode(Off, nil)
	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 42})
	guard.Verify()

	if guard.State() != StateBlocking {
		t.Errorf("the state is %s under the session's own set, want %s", guard.State(), StateBlocking)
	}

	guard.SetMode(Strict, nil)

	if guard.State() != StateSwitchedOff {
		t.Errorf("the state is %s with a standing set again and nothing read since, want %s",
			guard.State(), StateSwitchedOff)
	}
}

// A filter swapped for another of ours leaves the count as it was, what the set decides does not.
// A set that reads back the same way after its reinstall is not chased round the tick.
func TestASetThatDecidesOtherwiseIsInstalledAgainOnce(t *testing.T) {
	filters := &fakeFilters{composition: "installed"}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)

	filters.standing = Persisted{Filters: 7, Composition: "installed"}
	guard.Verify()
	if filters.blocked != 1 {
		t.Fatalf("blocked %d times with the set standing as installed", filters.blocked)
	}

	filters.standing = Persisted{Filters: 7, Composition: "swapped"}
	guard.Verify()
	if filters.blocked != 2 {
		t.Fatalf("blocked %d times; a set that decides otherwise was left standing", filters.blocked)
	}

	filters.standing = Persisted{Filters: 7, Composition: "swapped"}
	guard.Verify()
	if filters.blocked != 2 {
		t.Errorf("blocked %d times; the same reading after a reinstall went round again", filters.blocked)
	}

	filters.standing = Persisted{Filters: 7, Composition: "installed"}
	guard.Verify()
	filters.standing = Persisted{Filters: 7, Composition: "swapped"}
	guard.Verify()
	if filters.blocked != 3 {
		t.Errorf("blocked %d times; a swap after the set read right again was let stand", filters.blocked)
	}
}

func TestBootTimeFiltersThatWentMissingAreWrittenAgain(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	filters.boot = 5
	filters.standing = Persisted{Filters: 7, BootTime: 5}

	guard.Verify()
	if filters.blocked != 1 {
		t.Fatalf("blocked %d times with every boot-time filter standing", filters.blocked)
	}

	filters.standing = Persisted{Filters: 7, BootTime: 2}
	guard.Verify()
	if filters.blocked != 2 {
		t.Errorf("blocked %d times; boot-time filters went missing and were not written again", filters.blocked)
	}
}

func TestOnlyAStandingSetIsVerified(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)

	guard.Verify()

	if filters.blocked != 0 {
		t.Errorf("blocked %d times under a mode that blocks nothing yet", filters.blocked)
	}
}

func TestASetThatGoesWithTheServiceIsNotCountedAsMissing(t *testing.T) {
	filters := &fakeFilters{beside: true}
	guard := NewGuard(filters)
	guard.SetMode(Strict, nil)
	guard.TunnelUp(TunnelState{LUID: 4, Apps: AppSplit{Driver: true}})
	if filters.Installed().Persistent {
		t.Fatal("a set beside a sublayer that is not persistent reads as standing")
	}
	blocked := filters.blocked
	filters.standing = Persisted{}

	guard.Verify()

	if filters.blocked != blocked {
		t.Errorf("blocked %d more times; a set in a session is not standing by design",
			filters.blocked-blocked)
	}
}

// outlivingFilters stand for filters that lean on the running service.
type outlivingFilters struct {
	fakeFilters
	outlived int
}

func (f *outlivingFilters) Outlive() { f.outlived++ }

func TestStoppingTheServiceLetsTheStrictSetStandWithoutIt(t *testing.T) {
	for name, tunnel := range map[string]bool{"without a tunnel": false, "beside a tunnel": true} {
		filters := &outlivingFilters{}
		guard := NewGuard(filters)
		guard.SetMode(Strict, nil)
		if tunnel {
			guard.TunnelUp(TunnelState{LUID: 4})
		}

		guard.Stop()

		if filters.outlived != 1 {
			t.Errorf("%s: outlived %d times", name, filters.outlived)
		}
	}
}

func TestARestartKeepsTheSoftModeClosedUntilTheTunnelIsBack(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 5})

	guard.HoldRestart()
	guard.TunnelDown()

	if filters.released != 0 || filters.blocked != 2 || filters.lastLUID != 0 {
		t.Fatalf("released %d and blocked %d times on interface %d while the tunnel was raised again",
			filters.released, filters.blocked, filters.lastLUID)
	}

	guard.TunnelUp(TunnelState{LUID: 7})
	guard.TunnelDown()

	if filters.released != 1 {
		t.Fatalf("released %d times once the raised tunnel went down for good", filters.released)
	}
}

func TestARestartHeldClosedOpensOnceGivenUpOrTurnedOff(t *testing.T) {
	for name, end := range map[string]func(*Guard){
		"given up":   func(guard *Guard) { guard.ReleaseHold() },
		"turned off": func(guard *Guard) { guard.SetMode(Off, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			filters := &fakeFilters{}
			guard := NewGuard(filters)
			guard.SetMode(Soft, nil)
			guard.TunnelUp(TunnelState{LUID: 5})
			guard.HoldRestart()
			guard.TunnelDown()

			end(guard)

			if filters.released != 1 {
				t.Errorf("released %d times", filters.released)
			}
		})
	}
}

func TestASwitchThatFailsLeavesABrokenSessionHeldClosed(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.schedule = func(time.Duration, func()) {}
	guard.SetMode(Soft, nil)
	guard.TunnelUp(TunnelState{LUID: 5})
	guard.HoldRestart()
	guard.TunnelDown()

	guard.HoldClosed(time.Minute)
	guard.ReleaseSwitch()

	if filters.released != 0 {
		t.Errorf("released %d times", filters.released)
	}
}

func TestARestartBlocksNothingWithTheModeOff(t *testing.T) {
	filters := &fakeFilters{}
	guard := NewGuard(filters)
	guard.SetMode(Off, nil)

	guard.HoldRestart()
	guard.TunnelDown()

	if filters.blocked != 0 {
		t.Errorf("blocked %d times", filters.blocked)
	}
}
