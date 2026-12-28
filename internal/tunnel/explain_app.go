package tunnel

import (
	"slices"
	"time"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/splittunnel"
)

// What a session does with one program's flows, as the route answer names it.
const (
	// A proxy port takes whoever dials it: there is no program to tell apart.
	appUnjudged = "unjudged"
	appBlocked  = "blocked"

	// Every flow of the program goes past the tunnel, whatever the address.
	appBypass = "bypass"

	// Every flow of the program goes into the tunnel, whatever the address.
	appTunnel = "tunnel"

	// The route of the address is the program's route.
	appRules = "rules"

	// Only what the rules send into the tunnel reaches it, the rest goes past.
	appRulesOnly = "rulesOnly"

	// Only what the rules send into the tunnel reaches it, the rest is closed.
	appStrict = "strict"
)

// AppAnswer is what a session does with the program a route question names.
type AppAnswer struct {
	Verdict string `json:"verdict"`

	// Reason is why a program is blocked, the desktop blocks only always.
	Reason string `json:"reason,omitempty"`

	// PausedUntil is the Unix milliseconds a block let through for a while
	// resumes at.
	PausedUntil int64 `json:"pausedUntil,omitempty"`

	// Folder is the chosen folder the verdict comes from, where the list names no program of its own.
	Folder string `json:"folder,omitempty"`

	// LeftOut: the list names the program, and what holds the list did not take it.
	LeftOut bool `json:"leftOut,omitempty"`

	// Pending: nothing holds the list now, so the verdict is read from the config alone.
	Pending bool `json:"pending,omitempty"`
}

// appLists ask what holds the lists of programs, which knows a folder by what it came to.
type appLists struct {
	split   func(program string) splittunnel.Membership
	blocked func(program string) splittunnel.Membership
}

func (m *Manager) appListsInForce() appLists {
	return appLists{split: m.splitTunnel.Chosen, blocked: func(program string) splittunnel.Membership {
		if m.appBlock.State() != killswitch.AppBlockActive {
			return splittunnel.Membership{}
		}
		return m.splitTunnel.Blocked(program)
	}}
}

// naming is how one list takes a program: by which entry, and what is not certain of it.
type naming struct {
	entry   string
	leftOut bool
	pending bool
}

func (n naming) mark(answer *AppAnswer) {
	answer.LeftOut = answer.LeftOut || n.leftOut
	answer.Pending = answer.Pending || n.pending
	if splittunnel.IsFolder(n.entry) {
		answer.Folder = n.entry
	}
}

func namesProgram(entry, program string) bool {
	return samePath(entry, program) || splittunnel.IsFolder(entry) && underPath(entry, program)
}

// namingOf asks [inForce] about [program], and reads [list] itself where nothing holds it.
func namingOf(list []string, program string, inForce func(string) splittunnel.Membership) naming {
	if len(list) == 0 {
		return naming{}
	}
	named := slices.IndexFunc(list, func(entry string) bool { return namesProgram(entry, program) })
	held := inForce(program)
	switch {
	case held.InForce:
		return naming{entry: held.Entry, leftOut: held.Entry == "" && named >= 0}
	case named >= 0:
		return naming{entry: list[named], pending: true}
	default:
		return naming{pending: true}
	}
}

// pausedUntilOf is when the block of [program] resumes, zero where nothing let it through.
func pausedUntilOf(document map[string]any, program string, now time.Time) int64 {
	var resumes time.Time
	pauses := pausesOf(document)
	for _, entry := range stringList(document["blockedApps"]) {
		if !namesProgram(entry, program) {
			continue
		}
		for path, until := range pauses {
			if samePath(path, entry) && now.Before(until) && (resumes.IsZero() || until.Before(resumes)) {
				resumes = until
			}
		}
	}
	if resumes.IsZero() {
		return 0
	}
	return resumes.UnixMilli()
}

// appAnswerOf answers by the lists in force, with the config's own [blockedProgramsOf] and
// [AppSplit.keeping] for what they were made of. Under an including list the XRay core sees
// the chosen programs alone, so the service's own routes answer for the others.
func appAnswerOf(
	document map[string]any, own []string, lists appLists, program, engine string, adapter bool, now time.Time,
) AppAnswer {
	if !adapter {
		return AppAnswer{Verdict: appUnjudged}
	}
	mine := slices.ContainsFunc(own, func(path string) bool { return samePath(path, program) })
	answer := AppAnswer{Verdict: appRules}
	// No folder takes the client's own programs.
	if blocked, _ := blockedProgramsOf(document, own, now); !mine {
		block := namingOf(blocked, program, lists.blocked)
		block.mark(&answer)
		if block.entry != "" {
			answer.Verdict, answer.Reason = appBlocked, "always"
			return answer
		}
		answer.PausedUntil = pausedUntilOf(document, program, now)
	}

	split := appSplitOf(document).keeping(own)
	if !split.Wanted() {
		return answer
	}
	chosen := namingOf(split.Paths, program, lists.split)
	chosen.leftOut = chosen.leftOut && !mine
	chosen.mark(&answer)
	listed := chosen.entry != ""
	xray := engine == "xray"
	switch {
	case split.Mode == "exclude" && listed:
		answer.Verdict = appBypass
	case split.Mode == "include" && listed && !xray:
		answer.Verdict = appTunnel
	case split.Mode == "include" && !listed && xray:
		answer.Verdict = appRulesOnly
	case split.Mode == "include" && !listed && split.Strict:
		answer.Verdict = appStrict
	}
	return answer
}
