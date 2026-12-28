package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"verqis-service/internal/splittunnel"
)

func splitConfig(mode int, strict bool, programs ...string) []byte {
	listed := "["
	for index, program := range programs {
		if index > 0 {
			listed += ","
		}
		listed += fmt.Sprintf("%q", program)
	}
	return fmt.Appendf(nil, `{"protocol": "awg", "splitTunnelApps": %s], "appSplitTunnelType": %d, "strictSplitTunnel": "%v"}`,
		listed, mode, strict)
}

// takenAsListed is a holder that took every program of [raw] under its own path.
func takenAsListed(t *testing.T, raw []byte) appLists {
	document := mustDecode(t, raw)
	listed := func(list []string) map[string]string {
		taken := map[string]string{}
		for _, program := range list {
			taken[program] = program
		}
		return taken
	}
	return inForce(listed(appSplitOf(document).Paths), listed(stringList(document["blockedApps"])))
}

// inForce answers as a holder that took what [split] and [blocked] map to the
// entry naming it, nil is a list nothing holds.
func inForce(split, blocked map[string]string) appLists {
	held := func(taken map[string]string) func(string) splittunnel.Membership {
		return func(program string) splittunnel.Membership {
			return splittunnel.Membership{Entry: taken[program], InForce: taken != nil}
		}
	}
	return appLists{split: held(split), blocked: held(blocked)}
}

func TestARouteQuestionNamesWhatAnExcludingListDoesWithAProgram(t *testing.T) {
	game, browser := filepath.Join(t.TempDir(), "game"), filepath.Join(t.TempDir(), "browser")
	raw := splitConfig(splitExclude, false, game)

	if answer := appAnswerOf(mustDecode(t, raw), nil, takenAsListed(t, raw), game, "service", true, time.Now()); answer.Verdict != appBypass {
		t.Errorf("a listed program is %+v", answer)
	}
	if answer := appAnswerOf(mustDecode(t, raw), nil, takenAsListed(t, raw), browser, "service", true, time.Now()); answer.Verdict != appRules {
		t.Errorf("another program is %+v", answer)
	}
}

func TestUnderAnIncludingListTheEngineDecidesWhoTheRoutesAnswerFor(t *testing.T) {
	game, browser := filepath.Join(t.TempDir(), "game"), filepath.Join(t.TempDir(), "browser")
	raw := splitConfig(splitInclude, false, game)
	strict := splitConfig(splitInclude, true, game)

	for _, entry := range []struct {
		raw             []byte
		program, engine string
		want            string
	}{
		{raw, game, "service", appTunnel},
		{raw, browser, "service", appRules},
		{strict, browser, "service", appStrict},
		{raw, game, "xray", appRules},
		{raw, browser, "xray", appRulesOnly},
		{strict, browser, "xray", appRulesOnly},
	} {
		if answer := appAnswerOf(mustDecode(t, entry.raw), nil, takenAsListed(t, entry.raw), entry.program, entry.engine, true, time.Now()); answer.Verdict != entry.want {
			t.Errorf("%s under %s is %q, want %q", filepath.Base(entry.program), entry.engine, answer.Verdict, entry.want)
		}
	}
}

func TestARouteQuestionNamesABlockedProgramAndOneLetThroughForAWhile(t *testing.T) {
	game := filepath.Join(t.TempDir(), "game")
	now := time.UnixMilli(1_800_000_000_000)
	later := now.Add(15 * time.Minute)
	raw := fmt.Appendf(nil, `{"protocol": "awg", "blockedApps": [%q], "blockedAppsUntil": {%q: %d}}`,
		game, game, later.UnixMilli())

	if answer := appAnswerOf(mustDecode(t, raw), nil, takenAsListed(t, raw), game, "service", true, now); answer != (AppAnswer{Verdict: appRules, PausedUntil: later.UnixMilli()}) {
		t.Errorf("while let through it is %+v", answer)
	}
	if answer := appAnswerOf(mustDecode(t, raw), nil, takenAsListed(t, raw), game, "service", true, later); answer != (AppAnswer{Verdict: appBlocked, Reason: "always"}) {
		t.Errorf("once the pause is up it is %+v", answer)
	}
}

func TestTheClientsOwnProgramsFollowTheRoutesWhateverTheListsSay(t *testing.T) {
	own := ownProgramsIn(t.TempDir())

	for name, raw := range map[string][]byte{
		"blocked":  blockingConfig(own[:1], true, "[]"),
		"excluded": splitConfig(splitExclude, false, own[0]),
	} {
		if answer := appAnswerOf(mustDecode(t, raw), own, takenAsListed(t, raw), own[0], "service", true, time.Now()); answer != (AppAnswer{Verdict: appRules}) {
			t.Errorf("%s, it is %+v", name, answer)
		}
	}
}

func TestAProxyPortJudgesNoProgram(t *testing.T) {
	game := filepath.Join(t.TempDir(), "game")
	raw := blockingConfig([]string{game}, false, "[]")

	if answer := appAnswerOf(mustDecode(t, raw), nil, takenAsListed(t, raw), game, "service", false, time.Now()); answer.Verdict != appUnjudged {
		t.Errorf("without an adapter it is %+v", answer)
	}
}

func TestARouteQuestionAnswersForAFolderByWhatItsHolderTook(t *testing.T) {
	apps := t.TempDir()
	folder := apps + string(filepath.Separator)
	game, late := filepath.Join(apps, "Game", "game"), filepath.Join(apps, "late")
	neighbour := apps + "2" + string(filepath.Separator) + "game"
	taken := map[string]string{game: folder}
	excluded := splitConfig(splitExclude, false, folder)
	blocked := blockingConfig([]string{folder}, false, "[]")

	for _, entry := range []struct {
		name    string
		raw     []byte
		lists   appLists
		program string
		want    AppAnswer
	}{
		{"excluded with its folder", excluded, inForce(taken, nil), game,
			AppAnswer{Verdict: appBypass, Folder: folder}},
		{"left out of its folder", excluded, inForce(taken, nil), late,
			AppAnswer{Verdict: appRules, LeftOut: true}},
		{"beside the folder", excluded, inForce(taken, nil), neighbour,
			AppAnswer{Verdict: appRules}},
		{"excluded by a list nothing holds", excluded, inForce(nil, nil), game,
			AppAnswer{Verdict: appBypass, Folder: folder, Pending: true}},
		{"beside the folder of a list nothing holds", excluded, inForce(nil, nil), neighbour,
			AppAnswer{Verdict: appRules, Pending: true}},
		{"blocked with its folder", blocked, inForce(nil, taken), game,
			AppAnswer{Verdict: appBlocked, Reason: "always", Folder: folder}},
		{"left out of a blocked folder", blocked, inForce(nil, taken), late,
			AppAnswer{Verdict: appRules, LeftOut: true}},
	} {
		if answer := appAnswerOf(mustDecode(t, entry.raw), nil, entry.lists, entry.program, "service", true, time.Now()); answer != entry.want {
			t.Errorf("%s, it is %+v, want %+v", entry.name, answer, entry.want)
		}
	}
}

func TestAProgramIsLetThroughWithItsBlockedFolder(t *testing.T) {
	folder := t.TempDir() + string(filepath.Separator)
	now := time.UnixMilli(1_800_000_000_000)
	later := now.Add(15 * time.Minute)
	raw := fmt.Appendf(nil, `{"protocol": "awg", "blockedApps": [%q], "blockedAppsUntil": {%q: %d}}`,
		folder, folder, later.UnixMilli())

	answer := appAnswerOf(mustDecode(t, raw), nil, inForce(nil, nil), folder+"game", "service", true, now)
	if answer != (AppAnswer{Verdict: appRules, PausedUntil: later.UnixMilli()}) {
		t.Errorf("while its folder is let through it is %+v", answer)
	}
}

func TestNoFolderTakesTheClientsOwnPrograms(t *testing.T) {
	directory := t.TempDir()
	own := ownProgramsIn(directory)
	folder := directory + string(filepath.Separator)

	for name, raw := range map[string][]byte{
		"blocked":  blockingConfig([]string{folder}, false, "[]"),
		"excluded": splitConfig(splitExclude, false, folder),
	} {
		answer := appAnswerOf(mustDecode(t, raw), own, inForce(map[string]string{}, map[string]string{}), own[0], "service", true, time.Now())
		if answer != (AppAnswer{Verdict: appRules}) {
			t.Errorf("%s, it is %+v", name, answer)
		}
	}
}

// explaining answers where a name goes while the session behind it changes.
type explaining struct {
	standing
	asked   int
	changes func(asked int)
}

func (e *explaining) explainRoute(string, []netip.Addr) (RouteAnswer, error) {
	e.asked++
	e.changes(e.asked)
	return RouteAnswer{Engine: "service"}, nil
}

func choosing(mode int) []byte {
	return fmt.Appendf(nil, `{"protocol": "awg", "splitTunnelApps": ["C:\\bank.exe"], "appSplitTunnelType": %d}`, mode)
}

func TestARouteIsExplainedByOneSession(t *testing.T) {
	const include, exclude = 1, 2
	for name, test := range map[string]struct {
		changes int
		asked   int
		err     error
	}{
		"settled":           {0, 1, nil},
		"changed once":      {1, 2, nil},
		"changed each time": {2, 2, ErrNoRouteAnswer},
	} {
		t.Run(name, func(t *testing.T) {
			engine := &explaining{standing: standing{state: StateConnected}}
			manager := liveManager(t, engine, choosing(exclude))
			engine.changes = func(asked int) {
				if asked > test.changes {
					return
				}
				manager.mutex.Lock()
				manager.sessions++
				manager.config = choosing(include)
				manager.mutex.Unlock()
			}

			answer, err := manager.ExplainRoute("example.org", nil, "")

			if !errors.Is(err, test.err) || engine.asked != test.asked {
				t.Fatalf("asked %d times, %v; want %d, %v", engine.asked, err, test.asked, test.err)
			}
			if err == nil && answer.ChosenInTunnel != (test.changes > 0) {
				t.Errorf("the chosen programs in the tunnel: %v", answer.ChosenInTunnel)
			}
		})
	}
}

func TestTheModeOfTheChosenProgramsIsReadOnceForAConfig(t *testing.T) {
	engine := &explaining{standing: standing{state: StateConnected}, changes: func(int) {}}
	manager := liveManager(t, engine, choosing(1))
	for _, mode := range []int{1, 2} {
		config := choosing(mode)
		manager.mutex.Lock()
		manager.config = config
		manager.mutex.Unlock()

		answer, err := manager.ExplainRoute("example.org", nil, "")

		if err != nil || answer.ChosenInTunnel != (mode == 1) {
			t.Errorf("mode %d: chosen in the tunnel %v, %v", mode, answer.ChosenInTunnel, err)
		}
		if !sameBytes(manager.identity.raw, config) {
			t.Error("the config is read again for the next question")
		}
	}
}
