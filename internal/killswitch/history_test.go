package killswitch

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// moved is the history as the causes and states it went through.
func moved(guard *Guard) []string {
	var told []string
	for _, transition := range guard.Report().History {
		told = append(told, string(transition.Cause)+" "+string(transition.State))
	}
	return told
}

func wantMoved(t *testing.T, guard *Guard, want ...string) {
	t.Helper()
	if got := moved(guard); !slices.Equal(got, want) {
		t.Errorf("the protection moved through %q, want %q", got, want)
	}
}

func TestTheHistoryTellsAPauseFromTheModeTurnedOff(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	guard.Restore(Strict, nil, nil)
	guard.Lift(nil, CauseLiftedForPause)
	guard.PutBack(Strict, nil)
	guard.SetMode(Off, nil)

	wantMoved(t, guard, "start blocking", "lifted_for_pause off", "returned blocking", "chosen off")
}

func TestTheHistoryFollowsASoftModeThroughASession(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	guard.Restore(Soft, nil, nil)
	guard.TunnelUp(TunnelState{})
	guard.TunnelUp(TunnelState{LUID: 4})
	guard.TunnelUp(TunnelState{LUID: 4})
	guard.TunnelDown()

	wantMoved(t, guard, "start waiting", "tunnel_up waiting", "tunnel_up blocking", "tunnel_down waiting")
	if history := guard.Report().History; !history[1].Tunnel || history[3].Tunnel {
		t.Errorf("the tunnel under the steps reads %+v", history)
	}
}

func TestTheHistorySaysTheNetworkWasHeldBetweenSessionsOfAnyMode(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	guard.schedule = func(time.Duration, func()) {}
	guard.Restore(Off, nil, nil)
	guard.HoldClosed(time.Minute)
	guard.ReleaseHold()

	wantMoved(t, guard, "start off", "hold off", "hold_over off")
	if history := guard.Report().History; !history[1].Held || history[2].Held {
		t.Errorf("the hold reads %+v", history)
	}
}

func TestTheHistoryTellsARefusalAndTheRetryThatMendedIt(t *testing.T) {
	filters := &fakeFilters{fail: true}
	guard := NewGuard(filters)
	var retry func()
	guard.schedule = func(_ time.Duration, again func()) { retry = again }
	guard.SetMode(Strict, nil)
	filters.fail = false
	retry()

	wantMoved(t, guard, "chosen failed", "checked blocking")
}

func TestTheHistorySaysABlockHoldsTheChosenProgramsAlone(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	guard.SetChoice(Strict, nil, []string{`C:\Bank\bank.exe`})

	if history := guard.Report().History; len(history) != 1 || !history[0].ChosenOnly {
		t.Errorf("the history is %+v", history)
	}
}

func TestTheHistoryTellsATrialFromAChoice(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	guard.Try(nil, nil)
	guard.EndTry(nil)
	guard.Try(nil, nil)
	guard.SetChoice(Strict, nil, nil)

	// The confirmation leaves the state as it was, so it adds nothing.
	wantMoved(t, guard, "trial blocking", "trial_over off", "trial blocking")
}

func TestAStartThatCouldNotReadTheModeSaysWhatItKept(t *testing.T) {
	guard := NewGuard(&fakeFilters{standing: Persisted{Filters: 31}, standingErr: errors.New("BFE said no")})
	guard.RestoreUnread()

	wantMoved(t, guard, "start kept")
}

func TestTheHistoryKeepsTheLastTransitions(t *testing.T) {
	guard := NewGuard(&fakeFilters{})
	for range transitionsKept {
		guard.SetMode(Strict, nil)
		guard.SetMode(Off, nil)
	}

	if kept := len(guard.Report().History); kept != transitionsKept {
		t.Errorf("%d transitions kept, want %d", kept, transitionsKept)
	}
}
