//go:build windows || linux

package killswitch

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"verqis-service/internal/retry"
)

type fakeAppBlockSet struct {
	installs int
	releases int
	standing []blockFilter
	refusal  error
	stuck    bool
	// unnamed are the programs of a plan the set cannot name.
	unnamed []string
	dropped int64
}

func (s *fakeAppBlockSet) install(plan []blockFilter) (int, error) {
	if s.refusal != nil {
		return 0, s.refusal
	}
	s.installs++
	s.standing = plan
	named := 0
	for _, program := range blockedPrograms(plan) {
		if !slices.Contains(s.unnamed, program) {
			named++
		}
	}
	return named, nil
}

func (s *fakeAppBlockSet) refused() (int64, bool) { return s.dropped, true }

func (s *fakeAppBlockSet) release() error {
	if s.stuck {
		return errors.New("stuck")
	}
	s.releases++
	s.standing = nil
	return nil
}

var game = []string{`C:\Games\game.exe`}

// A filter without its programs would act for the whole machine.
func TestEveryFilterOfTheAppBlockHoldsToThePrograms(t *testing.T) {
	plan := planAppBlock(game, 3, prefixes(t, "192.168.0.0/16", "fe80::/10"))

	if len(plan) == 0 {
		t.Fatal("the plan is empty, so it proves nothing")
	}
	for _, filter := range plan {
		if len(filter.Blocked) != len(game) {
			t.Errorf("%q holds to %d programs, want %d", filter.Name, len(filter.Blocked), len(game))
		}
		if filter.Match == matchOwnService || filter.Match == matchChosen {
			t.Errorf("%q names another kind of program", filter.Name)
		}
	}
}

func TestTheAppBlockActsBothWaysInBothFamilies(t *testing.T) {
	plan := planAppBlock(game, 0, nil)

	ways := map[string]bool{}
	for _, filter := range plan {
		if !filter.Permit && filter.Match == matchEverything {
			ways[fmt.Sprintf("%s %v", filter.Family, filter.Inbound)] = true
		}
	}
	if len(ways) != 4 {
		t.Errorf("the programs are blocked on %d layers, want all four", len(ways))
	}
}

// The loopback beats the tunnel, which beats the local network: a local address
// the tunnel carries is no local network.
func TestTheAppBlockWeighsTheLoopbackAboveTheTunnelAboveTheLocalNetwork(t *testing.T) {
	plan := planAppBlock(game, 3, prefixes(t, "192.168.0.0/16"))

	weights := map[blockMatch]uint8{}
	for _, filter := range plan {
		weights[filter.Match] = filter.Weight
	}
	if !(weights[matchLocalTraffic] > weights[matchTunnel] &&
		weights[matchTunnel] > weights[matchNetwork] &&
		weights[matchNetwork] > weights[matchEverything]) {
		t.Errorf("weights %v", weights)
	}
	for _, filter := range plan {
		if filter.Match == matchTunnel && filter.Permit {
			t.Errorf("%q permits the tunnel", filter.Name)
		}
	}
}

func TestWithoutTheBypassTheLocalNetworkIsBlockedToo(t *testing.T) {
	plan := planAppBlock(game, 3, nil)

	for _, filter := range plan {
		if filter.Permit && filter.Match != matchLocalTraffic {
			t.Errorf("%q permits beyond the machine itself", filter.Name)
		}
	}
	if got := count(plan, matchLocalTraffic); got != 4 {
		t.Errorf("the loopback is permitted %d times, want all four layers", got)
	}
}

func TestNoProgramPlansNothing(t *testing.T) {
	if plan := planAppBlock(nil, 3, prefixes(t, "192.168.0.0/16")); len(plan) != 0 {
		t.Errorf("%d filters for no program", len(plan))
	}
}

func TestTheAppBlockStandsWithTheSessionAlone(t *testing.T) {
	set := &fakeAppBlockSet{}
	block := &AppBlock{set: set}

	block.Hold(3, game, lan)
	if set.standing == nil || block.State() != AppBlockActive {
		t.Fatalf("the set did not go in with the session: %q", block.State())
	}
	block.Release()
	if set.standing != nil || block.State() != AppBlockOff {
		t.Error("the set outlived the session")
	}
}

func TestTheSamePlanIsNotInstalledAgainAndAnEmptyListComesOff(t *testing.T) {
	set := &fakeAppBlockSet{}
	block := &AppBlock{set: set}
	block.Hold(3, game, lan)

	block.Hold(3, game, lan)
	if set.installs != 1 {
		t.Errorf("the same plan went in %d times", set.installs)
	}
	block.Hold(3, append(game, `C:\Games\other.exe`), lan)
	if set.installs != 2 || len(blockedPrograms(set.standing)) != 2 {
		t.Errorf("a longer list: %d installs, %d programs", set.installs, len(blockedPrograms(set.standing)))
	}
	block.Hold(3, nil, lan)
	if set.standing != nil || block.State() != AppBlockOff {
		t.Error("an emptied list left the set standing")
	}
}

func TestARefusedAppBlockSaysWhy(t *testing.T) {
	for _, test := range []struct {
		refusal error
		want    AppBlockState
	}{
		{errors.New("refused"), AppBlockFailed},
		{fmt.Errorf("%w: no BPF", errors.ErrUnsupported), AppBlockUnsupported},
	} {
		set := &fakeAppBlockSet{refusal: test.refusal}
		block := &AppBlock{set: set, retry: setRetry{retry.Paced{Schedule: (&attempts{}).schedule}}}

		block.Hold(3, game, nil)
		if block.State() != test.want {
			t.Errorf("%v reads %q, want %q", test.refusal, block.State(), test.want)
		}
		set.refusal = nil
		block.Hold(3, game, nil)
		if block.State() != AppBlockActive {
			t.Errorf("the next hold did not try again: %q", block.State())
		}
	}
}

func TestAnAppBlockRefusedForAMomentGoesInOnTheRetry(t *testing.T) {
	set := &fakeAppBlockSet{refusal: errors.New("refused")}
	retries := &attempts{}
	block := &AppBlock{set: set, retry: setRetry{retry.Paced{Schedule: retries.schedule}}}
	block.Hold(3, game, nil)

	set.refusal = nil
	other := []string{`C:\Games\other.exe`}
	block.Hold(3, other, nil)
	set.refusal = errors.New("refused")
	block.Hold(3, game, nil)
	set.refusal = nil
	retries.run(t)

	if block.State() != AppBlockActive || !slices.Equal(blockedPrograms(set.standing), game) {
		t.Errorf("after the retry the block reads %q over %v", block.State(), blockedPrograms(set.standing))
	}
}

func TestTheRetryOfARefusedAppBlockLeavesASessionGoneUnblocked(t *testing.T) {
	set := &fakeAppBlockSet{refusal: errors.New("refused")}
	retries := &attempts{}
	block := &AppBlock{set: set, retry: setRetry{retry.Paced{Schedule: retries.schedule}}}
	block.Hold(3, game, nil)

	set.refusal = nil
	block.Release()
	retries.run(t)

	if set.standing != nil || set.installs != 0 || block.State() != AppBlockOff {
		t.Errorf("a session gone has %d installs, %q", set.installs, block.State())
	}
}

func TestTheAppBlockReportsWhatItNamedOnlyWhileASetStands(t *testing.T) {
	set := &fakeAppBlockSet{unnamed: []string{`C:\Games\gone.exe`}, dropped: 7}
	block := &AppBlock{set: set}
	if _, held := block.Report(); held {
		t.Fatal("a report with no set standing")
	}

	block.Hold(3, append(game, `C:\Games\gone.exe`), nil)
	report, held := block.Report()
	if !held || report.Programs != 1 || report.RefusedPackets != 7 || !report.Counted {
		t.Errorf("the report reads %+v, %v", report, held)
	}
	block.Release()
	if _, held := block.Report(); held {
		t.Error("the report outlived the set")
	}
}

func TestAnAppBlockThatWouldNotComeOffIsTakenDownOnTheRetry(t *testing.T) {
	set := &fakeAppBlockSet{}
	retries := &attempts{}
	block := &AppBlock{set: set, retry: setRetry{retry.Paced{Schedule: retries.schedule}}}
	block.Hold(3, game, nil)

	set.stuck = true
	block.Release()
	if set.standing == nil || block.State() != AppBlockFailed {
		t.Fatalf("a set that stands reads as %q", block.State())
	}
	set.stuck = false
	retries.run(t)
	if set.standing != nil || block.State() != AppBlockOff {
		t.Fatalf("the retry left the set standing, %q", block.State())
	}
}

func TestAProgramTheAppBlockCouldNotNameIsTriedAgainWithTheSameList(t *testing.T) {
	updating := `C:\Games\updating.exe`
	set := &fakeAppBlockSet{unnamed: []string{updating}}
	retries := &attempts{}
	block := &AppBlock{set: set, missing: setRetry{retry.Paced{Schedule: retries.schedule}}}
	block.Hold(3, append(game, updating), nil)
	if report, _ := block.Report(); report.Programs != 1 || block.State() != AppBlockActive {
		t.Fatalf("the program that could be named is not blocked: %+v, %q", report, block.State())
	}

	set.unnamed = nil
	retries.run(t)

	if report, _ := block.Report(); report.Programs != 2 || set.installs != 2 {
		t.Errorf("the retry named %d programs in %d installs, want both in two", report.Programs, set.installs)
	}
	block.Hold(3, append(game, updating), nil)
	if set.installs != 2 {
		t.Errorf("a set that names every program went in again: %d installs", set.installs)
	}
}

func TestAProgramThatStaysUnnamedIsTriedOnlySoOften(t *testing.T) {
	set := &fakeAppBlockSet{unnamed: game}
	retries := &attempts{}
	block := &AppBlock{set: set, missing: setRetry{retry.Paced{Schedule: retries.schedule}}}
	block.Hold(3, game, nil)

	for range missingTriesMost {
		retries.run(t)
	}

	if len(retries.queued) != 0 {
		t.Errorf("a program that never shows up is still tried after %d installs", set.installs)
	}
}

func TestOnlyAnAppBlockThatLeftProgramsOutCountsThem(t *testing.T) {
	updating := `C:\Games\updating.exe`
	set := &fakeAppBlockSet{unnamed: []string{updating}}
	retries := &attempts{}
	block := &AppBlock{set: set, missing: setRetry{retry.Paced{Schedule: retries.schedule}}, retry: setRetry{retry.Paced{Schedule: retries.schedule}}}
	block.Hold(3, append(game, updating), nil)
	if named, asked, short := block.Shortfall(); !short || named != 1 || asked != 2 {
		t.Fatalf("a short set reads %d of %d, %v", named, asked, short)
	}

	set.refusal = errors.New("refused")
	block.Hold(3, append(game, `C:\Games\other.exe`), nil)
	if _, _, short := block.Shortfall(); short {
		t.Errorf("a set that did not go in counts as short")
	}

	set.refusal = nil
	set.unnamed = nil
	block.Hold(3, append(game, updating), nil)
	if named, asked, short := block.Shortfall(); short {
		t.Errorf("a set that names every program reads %d of %d", named, asked)
	}
}
