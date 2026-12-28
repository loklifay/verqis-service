package killswitch

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/guestfw"
)

// wallOf records what the firewall was asked, each answer taking [takes].
func wallOf(takes time.Duration, answers ...error) (*guestWall, *[]string) {
	var asked []string
	answer := func(what string) func() error {
		return func() error {
			time.Sleep(takes)
			asked = append(asked, what)
			if len(answers) == 0 {
				return nil
			}
			err := answers[0]
			answers = answers[1:]
			return err
		}
	}
	return &guestWall{close: answer("close"), open: answer("open")}, &asked
}

// noGuests keeps a test off the firewall of the machine it runs on.
func noGuests() *guestWall {
	wall, _ := wallOf(0)
	return wall
}

func TestOnlyAMachineWithNoWayOutClosesItsGuests(t *testing.T) {
	for _, entry := range []struct {
		name string
		plan Plan
		want bool
	}{
		{"nothing blocked", Plan{}, false},
		{"the strict mode without a tunnel", Plan{Blocking: true, Persistent: true}, true},
		{"beside a tunnel", Plan{Blocking: true, TunnelLUID: 7}, false},
		{"beside a tunnel taking over", Plan{Blocking: true, JoiningLUID: 7}, false},
		{"the chosen programs alone", Plan{Blocking: true, Chosen: []string{`C:\bank.exe`}}, false},
	} {
		if got := entry.plan.closesGuests(); got != entry.want {
			t.Errorf("%s: guests closed = %v, want %v", entry.name, got, entry.want)
		}
	}
}

func TestTheGuestsFollowTheLastWord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wall, asked := wallOf(time.Second)

		wall.want(true)
		synctest.Wait()
		wall.want(false)
		wall.want(true)
		wall.want(false)
		time.Sleep(time.Minute)
		wall.want(false)
		time.Sleep(time.Minute)

		if want := []string{"close", "open"}; !slices.Equal(*asked, want) {
			t.Errorf("the firewall was asked to %v, want %v", *asked, want)
		}
	})
}

func TestARefusedRuleIsTriedAgainUntilItStands(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wall, asked := wallOf(0, errors.New("the service is starting"), nil)

		wall.want(true)
		time.Sleep(10 * time.Minute)

		if want := []string{"close", "close"}; !slices.Equal(*asked, want) {
			t.Errorf("the firewall was asked to %v, want %v", *asked, want)
		}
	})
}

func TestAWindowsWithoutTheFirewallIsAskedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wall, asked := wallOf(0, guestfw.ErrUnsupported)

		wall.want(true)
		time.Sleep(10 * time.Minute)

		if want := []string{"close"}; !slices.Equal(*asked, want) {
			t.Errorf("the firewall was asked to %v, want %v", *asked, want)
		}
	})
}

func TestTheSweepLeavesAWallThisRunPutUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		restored, asked := wallOf(0)
		restored.want(true)
		restored.sweep()
		time.Sleep(time.Second)
		if want := []string{"close"}; !slices.Equal(*asked, want) {
			t.Errorf("under the strict mode the firewall was asked to %v, want %v", *asked, want)
		}

		left, asked := wallOf(0)
		left.sweep()
		time.Sleep(time.Second)
		if want := []string{"open"}; !slices.Equal(*asked, want) {
			t.Errorf("after an earlier run the firewall was asked to %v, want %v", *asked, want)
		}
	})
}

func TestAStopWaitsForTheGuestsButNotForLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for takes, want := range map[time.Duration]time.Duration{
			time.Second: time.Second,
			time.Hour:   guestsLimit,
		} {
			wall, _ := wallOf(takes)
			wall.want(true)
			began := time.Now()
			wall.settle(guestsLimit)
			if waited := time.Since(began); waited != want {
				t.Errorf("a firewall taking %v held the stop for %v, want %v", takes, waited, want)
			}
		}
		time.Sleep(2 * time.Hour)
	})
}
