package killswitch

import "time"

// transitionsKept bounds the history, the oldest goes first.
const transitionsKept = 32

// Cause is what moved the protection, in the words the diagnostics carry.
type Cause string

const (
	// CauseStart is the service coming up: of the time before it nothing is known.
	CauseStart Cause = "start"

	CauseChosen    Cause = "chosen"
	CauseTrial     Cause = "trial"
	CauseTrialOver Cause = "trial_over"

	// A client's fallback that ran out ends in a stop like any other.
	CauseLiftedForPause Cause = "lifted_for_pause"
	CauseLiftedForStop  Cause = "lifted_for_stop"
	CauseReturned       Cause = "returned"

	CauseTunnelUp   Cause = "tunnel_up"
	CauseTunnelDown Cause = "tunnel_down"

	// CauseHold keeps the network closed between two sessions, CauseHoldOver is its end.
	CauseHold     Cause = "hold"
	CauseHoldOver Cause = "hold_over"

	// CauseChecked is a step nobody asked for: a check of what stands, a retry or a recount.
	CauseChecked Cause = "checked"
)

// Standing is what the guard could say of the protection at one moment, with no program, name or address.
type Standing struct {
	Mode      Mode
	State     State
	Shortfall Shortfall

	// Tunnel is whether a session was up, left false under the off mode, which does not depend on it.
	Tunnel bool

	// Held is the network closed between two sessions, whatever the mode.
	Held bool

	// ChosenOnly is a block held to the chosen programs, the rest of the machine open.
	ChosenOnly bool
}

// Transition is the protection moving to another [Standing].
type Transition struct {
	At    time.Time
	Cause Cause
	Standing
}

func (g *Guard) standingLocked() Standing {
	standing := Standing{Mode: g.mode, State: g.state(), Shortfall: g.shortfall, ChosenOnly: g.programs > 0}
	standing.Held = g.applied.Blocking && (g.held || g.restarting)
	if standing.State != StateOff {
		standing.Tunnel = g.tunnelUp
	}
	return standing
}

// note keeps where a step led the protection, unless it stayed where it was.
func (g *Guard) note(cause Cause) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	standing := g.standingLocked()
	if last := len(g.history) - 1; last >= 0 && g.history[last].Standing == standing {
		return
	}
	g.history = append(g.history, Transition{At: time.Now(), Cause: cause, Standing: standing})
	if extra := len(g.history) - transitionsKept; extra > 0 {
		g.history = append(g.history[:0:0], g.history[extra:]...)
	}
}
