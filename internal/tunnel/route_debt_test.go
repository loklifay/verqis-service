package tunnel

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"verqis-service/internal/retry"
)

// stuckTable takes routes off once each has refused [refusals] times, and
// records what it took.
type stuckTable struct {
	refusals int
	tried    map[netip.Prefix]int
	taken    []netip.Prefix
}

func (s *stuckTable) remove(prefixes []netip.Prefix) []netip.Prefix {
	if s.tried == nil {
		s.tried = map[netip.Prefix]int{}
	}
	var stayed []netip.Prefix
	for _, prefix := range prefixes {
		s.tried[prefix]++
		if s.tried[prefix] <= s.refusals {
			stayed = append(stayed, prefix)
			continue
		}
		s.taken = append(s.taken, prefix)
	}
	return stayed
}

// heldDebt runs its retries when the test says, not on a timer.
func heldDebt() (*routeDebt, *[]func()) {
	var waiting []func()
	return &routeDebt{Paced: retry.Paced{Schedule: func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}}}, &waiting
}

func runRetries(waiting *[]func()) {
	for len(*waiting) > 0 {
		next := (*waiting)[0]
		*waiting = (*waiting)[1:]
		next()
	}
}

func TestARouteThatWouldNotDeleteIsTakenBackLater(t *testing.T) {
	debt, waiting := heldDebt()
	table := &stuckTable{refusals: 1}
	stale := netip.MustParsePrefix("203.0.113.0/24")
	table.tried = map[netip.Prefix]int{stale: 1}

	debt.owe([]netip.Prefix{stale}, table.remove, func() bool { return true })
	if debt.pending() != 1 {
		t.Fatalf("pending = %d, want the route owed", debt.pending())
	}
	runRetries(waiting)

	if !slices.Equal(table.taken, []netip.Prefix{stale}) {
		t.Errorf("taken = %v, want the stale route", table.taken)
	}
	if debt.pending() != 0 {
		t.Errorf("pending = %d after the route went", debt.pending())
	}
}

func TestARetryAfterTheSessionEndedTakesNothing(t *testing.T) {
	debt, waiting := heldDebt()
	table := &stuckTable{}
	running := true

	debt.owe([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, table.remove, func() bool { return running })
	running = false
	runRetries(waiting)

	if len(table.taken) != 0 {
		t.Errorf("an ended session's debt took %v, which a later session may have laid", table.taken)
	}
	if debt.pending() != 0 {
		t.Errorf("pending = %d, want the ended session's debt dropped", debt.pending())
	}
}

func TestARouteNamedAgainIsNotTakenBack(t *testing.T) {
	debt, waiting := heldDebt()
	table := &stuckTable{}
	again := netip.MustParsePrefix("203.0.113.0/24")
	gone := netip.MustParsePrefix("198.51.100.0/24")

	debt.owe([]netip.Prefix{again, gone}, table.remove, func() bool { return true })
	debt.forgive([]netip.Prefix{again})
	runRetries(waiting)

	if !slices.Equal(table.taken, []netip.Prefix{gone}) {
		t.Errorf("taken = %v, want only the route no change names", table.taken)
	}
}

func TestARouteThatKeepsRefusingIsTriedLessOften(t *testing.T) {
	var waits []time.Duration
	var waiting []func()
	debt := &routeDebt{Paced: retry.Paced{Schedule: func(wait time.Duration, again func()) {
		waits = append(waits, wait)
		waiting = append(waiting, again)
	}}}
	table := &stuckTable{refusals: 3}

	debt.owe([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, table.remove, func() bool { return true })
	runRetries(&waiting)

	want := []time.Duration{firstRouteRetry, 2 * firstRouteRetry, 4 * firstRouteRetry, 8 * firstRouteRetry}
	if !slices.Equal(waits, want) {
		t.Errorf("waits = %v, want %v", waits, want)
	}
	if debt.pending() != 0 {
		t.Errorf("pending = %d once the route went", debt.pending())
	}
}

// heldLayDebt runs its retries when the test says, not on a timer.
func heldLayDebt() (*layDebt, *[]func()) {
	var waiting []func()
	return &layDebt{Paced: retry.Paced{Schedule: func(_ time.Duration, again func()) {
		waiting = append(waiting, again)
	}}}, &waiting
}

func TestASetThatWentInPartlyIsLaidAgainUntilItAllStands(t *testing.T) {
	debt, waiting := heldLayDebt()
	tries, paid := 0, 0

	debt.owe(func() bool { tries++; return tries == 3 }, func() { paid++ }, func() bool { return true })
	runRetries(waiting)

	if tries != 3 || paid != 1 {
		t.Errorf("tries = %d, paid = %d; want 3 and 1", tries, paid)
	}
	if debt.owed() {
		t.Error("still owed once the set stands")
	}
}

func TestASessionThatEndedIsOwedNoRoutes(t *testing.T) {
	debt, waiting := heldLayDebt()
	tries := 0

	debt.owe(func() bool { tries++; return false }, func() {}, func() bool { return false })
	runRetries(waiting)

	if tries != 0 || debt.owed() {
		t.Errorf("tries = %d, owed = %v for a session that is over", tries, debt.owed())
	}
}

func TestAnotherNetworkTriesTheSetAtOnce(t *testing.T) {
	debt, waiting := heldLayDebt()
	paid := false

	debt.owe(func() bool { return true }, func() { paid = true }, func() bool { return true })
	debt.now()

	if !paid {
		t.Fatal("the set was not tried on the new network")
	}
	runRetries(waiting)
	if debt.owed() {
		t.Error("the turn already scheduled owes the set again")
	}
}

func TestTheTriesSpreadOutAsTheyFail(t *testing.T) {
	var waits []time.Duration
	var waiting []func()
	debt := &layDebt{Paced: retry.Paced{Schedule: func(wait time.Duration, again func()) {
		waits = append(waits, wait)
		waiting = append(waiting, again)
	}}}

	debt.owe(func() bool { return false }, func() {}, func() bool { return true })
	for len(waits) < 9 {
		next := waiting[0]
		waiting = waiting[1:]
		next()
	}

	if waits[0] != firstRouteRetry || waits[1] != 2*firstRouteRetry || waits[len(waits)-1] != lastRouteRetry {
		t.Errorf("waits = %v, want doubling from %v up to %v", waits, firstRouteRetry, lastRouteRetry)
	}
}
