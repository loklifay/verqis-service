// Package killswitch decides when traffic outside the tunnel may leave the machine.
// amneziawg-windows already blocks beside a full-route tunnel, this adds blocking
// while no tunnel is up.
package killswitch

import (
	"net/netip"
	"slices"
	"strings"
)

type Mode string

const (
	// Off blocks nothing.
	Off Mode = "off"

	// Soft blocks while a tunnel is up, so a broken tunnel does not fall back to the open network.
	Soft Mode = "soft"

	// Strict blocks whenever no tunnel is up, before the first one included.
	Strict Mode = "strict"
)

func ParseMode(value string) Mode {
	mode, _ := ModeOf(value)
	return mode
}

// ModeOf is [ParseMode] that says whether [value] named a mode at all.
func ModeOf(value string) (Mode, bool) {
	switch mode := Mode(strings.ToLower(strings.TrimSpace(value))); mode {
	case Off, Soft, Strict:
		return mode, true
	default:
		return Off, false
	}
}

// Shortfall is what an installed strict set does not keep of the mode's promise.
type Shortfall string

const (
	ShortfallNone Shortfall = ""

	// The boot-time set did not go in: nothing blocks between TCP/IP start and BFE. Tried again.
	ShortfallBootTime Shortfall = "boot"

	// The set lives in a dynamic session and goes with the service. No retry helps until the next boot.
	ShortfallService Shortfall = "service"

	// The last change did not go in, the set before it blocks. Tried again.
	ShortfallOutdated Shortfall = "outdated"

	// What the chosen programs start is not held while no tunnel is up. Tried again.
	ShortfallChildren Shortfall = "children"

	// The same with no driver to hold them: not installed, or another product's. Not tried again.
	ShortfallNoDriver Shortfall = "driver"
)

// IncompleteError is a [Filters.Block] that installed the plan's live set and
// fell short of the rest. The set stands and must not be taken down.
type IncompleteError struct {
	Shortfall Shortfall
	Err       error
}

func (e *IncompleteError) Error() string {
	if e.Err == nil {
		return "the kill switch stands short of its mode: " + string(e.Shortfall)
	}
	return "the kill switch stands short of its mode: " + string(e.Shortfall) + ": " + e.Err.Error()
}

func (e *IncompleteError) Unwrap() error { return e.Err }

// ChosenTracker holds the chosen programs, and what they start, while no session does.
// A filter names one executable, and a child of another name is not it.
type ChosenTracker interface {
	Track(paths []string) error
}

type Filters interface {
	// Block installs the plan's filters, a zero tunnel LUID permits no tunnel. [IncompleteError] means installed.
	Block(plan Plan, allowedDNS []string) error

	// PermitNetworks names the addresses that deliberately bypass the tunnel.
	PermitNetworks(networks []netip.Prefix)

	// PermitAnswer lets out what a name answer routes past the tunnel, in the set standing and every set after it.
	PermitAnswer(destination netip.Prefix) error
	ForgetAnswers(destinations []netip.Prefix)

	// RetainAnswers forgets every answered destination [standing] does not name.
	RetainAnswers(standing []netip.Prefix)

	// Installed is what is in place now, for the diagnostics snapshot.
	Installed() Installed

	// Standing is what WFP holds for us, whoever put it there. After a restart a persistent set can stand while nothing is Installed.
	Standing() (Persisted, error)

	// SessionStanding reads what stands of the set this process put in for its own lifetime, counted is false where there is none.
	SessionStanding() (standing Persisted, counted bool, err error)

	// Release answers whether the set came off, one that did not still stands.
	Release() error
}

// Installed is what WFP holds for us now. The strict set has no session by design,
// which Persistent says.
type Installed struct {
	Filters    int
	Session    bool
	Persistent bool

	// BootTime is the set this run wrote for the moment before BFE starts.
	BootTime int

	// Unnamed are the chosen programs WFP could not name, so nothing holds them.
	Unnamed []string

	// Programs counts the chosen programs the set holds by name, zero for the whole machine.
	Programs int

	// Unheld: what the chosen programs start was held and is no longer.
	Unheld bool

	// Composition is the digest of the persistent set as it went in, empty where none did.
	Composition string
}

// Persisted is what a strict mode has left standing, whoever installed it.
type Persisted struct {
	// Everything standing right now, [Persisted.Disabled] included.
	Filters int

	// Disabled are those BFE switched off because the provider's service does not start automatically.
	// They block nothing and look like the rest.
	Disabled int

	// BootTime is the set acting before BFE finishes.
	BootTime int

	// Composition is the digest of what the standing filters decide, as [Installed.Composition].
	Composition string

	// Reach is whom the standing blocks hold, read from the blocks themselves.
	Reach Reach
}

// Reach is whom a standing set blocks, empty where it was not read.
type Reach string

const (
	ReachMachine Reach = "machine"
	ReachChosen  Reach = "chosen"

	// ReachPartial is a set that is not whole: a block missing, or blocks of both kinds.
	ReachPartial Reach = "partial"
)

func (p Persisted) Total() int { return p.Filters + p.BootTime }

// State is what the guard is doing now, as opposed to the chosen mode.
type State string

const (
	// No mode is chosen, and nothing is meant to be blocking.
	StateOff State = "off"

	// Ours are in: traffic outside the tunnel does not leave.
	StateBlocking State = "blocking"

	// The tunnel's own service blocks, a second set from us would block the interface it permits.
	StateTunnel State = "tunnel"

	// A mode is chosen and nothing blocks yet: soft without a tunnel, or a tunnel without an adapter.
	StateWaiting State = "waiting"

	// The filters would not install and none stand: the mode is on and the machine is open.
	StateFailed State = "failed"

	// Strict filters outlived their process and no mode asks for them.
	StateOrphaned State = "orphaned"

	// The stored mode could not be read at startup, the filters standing stay until the client names a mode.
	StateKept State = "kept"

	// Ours stand and BFE switched them off, as it does for a provider whose service does not start automatically.
	StateSwitchedOff State = "switched_off"
)

type TunnelState struct {
	// OwnFilters: amneziawg-windows blocks beside the tunnel only for one peer with its own routes
	// and a default route in AllowedIPs.
	OwnFilters bool

	// LUID is the tunnel adapter, zero until it is found.
	LUID uint64

	// Joining is the adapter of the other engine raised beside the session, permitted until the handover ends.
	Joining uint64

	Apps AppSplit
}

// AppSplit is what the filters need of the session's split by application.
type AppSplit struct {
	// Chosen are the programs an including list sends through the tunnel, the filters then hold these alone.
	Chosen []string

	// Driver says a policy is in the split tunnel driver, whose sublayers a machine-wide set joins.
	Driver bool
}

type Plan struct {
	Blocking   bool
	TunnelLUID uint64

	// JoiningLUID is permitted beside [TunnelLUID], see [TunnelState.Joining].
	JoiningLUID uint64

	// Persistent is for the strict mode alone, which blocks while nothing of ours runs.
	Persistent bool

	// Chosen narrows the block to these programs, empty blocks the machine.
	Chosen []string

	BesideDriver bool
}

func (p Plan) same(other Plan) bool {
	return p.Blocking == other.Blocking &&
		p.TunnelLUID == other.TunnelLUID &&
		p.JoiningLUID == other.JoiningLUID &&
		p.Persistent == other.Persistent &&
		p.BesideDriver == other.BesideDriver &&
		slices.Equal(p.Chosen, other.Chosen)
}

// planFor answers what should be in place. A tunnel filtering for itself takes our block off.
// Until an unfiltered tunnel's adapter is known, strict blocks and soft waits.
// Without a tunnel, strict holds [chosen] alone. [held] closes the gap between two sessions in any mode.
func planFor(mode Mode, chosen []string, tunnelUp bool, tunnel TunnelState, held bool) Plan {
	if held && mode != Strict && (!tunnelUp || (!tunnel.OwnFilters && tunnel.LUID == 0)) {
		return Plan{Blocking: true, Chosen: chosen}
	}
	switch mode {
	case Strict:
		if !tunnelUp {
			return Plan{Blocking: true, Persistent: true, Chosen: chosen}
		}
		if tunnel.OwnFilters {
			return Plan{}
		}
		return tunnel.Apps.scope(Plan{Blocking: true, TunnelLUID: tunnel.LUID, JoiningLUID: tunnel.Joining, Persistent: true})
	case Soft:
		if tunnelUp && !tunnel.OwnFilters && tunnel.LUID != 0 {
			return tunnel.Apps.scope(Plan{Blocking: true, TunnelLUID: tunnel.LUID, JoiningLUID: tunnel.Joining})
		}
		return Plan{}
	default:
		return Plan{}
	}
}

// heldPrograms counts the chosen paths the set names, a path WFP could not name is held by nothing.
func heldPrograms(chosen, unnamed []string) int {
	held := make(map[string]struct{}, len(chosen))
	for _, path := range chosen {
		held[path] = struct{}{}
	}
	for _, path := range unnamed {
		delete(held, path)
	}
	return len(held)
}

func (a AppSplit) scope(plan Plan) Plan {
	if len(a.Chosen) > 0 {
		plan.Chosen = a.Chosen
		return plan
	}
	plan.BesideDriver = a.Driver
	return plan
}
