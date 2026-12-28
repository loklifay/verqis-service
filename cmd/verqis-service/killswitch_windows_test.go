package main

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"verqis-service/internal/killswitch"
)

func TestTheKillSwitchCommandTakesStatusAndRelease(t *testing.T) {
	// Refused before any WFP access, so safe at any privilege level.
	if err := killSwitch("disable"); err == nil {
		t.Fatal("an unknown action was accepted")
	}
}

func TestTheStatusSaysWhatTheNumbersMean(t *testing.T) {
	cases := []struct {
		name     string
		standing killswitch.Persisted
		wanted   string
	}{
		{"switched off", killswitch.Persisted{Filters: 62, Disabled: 62}, "block nothing"},
		{"blocking", killswitch.Persisted{Filters: 62, BootTime: 58, Reach: killswitch.ReachMachine},
			"is blocked right now"},
		{"the chosen programs", killswitch.Persisted{Filters: 14, Reach: killswitch.ReachChosen},
			"every other program goes as usual"},
		{"not whole", killswitch.Persisted{Filters: 61, Reach: killswitch.ReachPartial}, "not as one whole set"},
		{"only at the next boot", killswitch.Persisted{BootTime: 58}, "at the next boot"},
		{"nothing at all", killswitch.Persisted{}, "Nothing of the kill switch"},
	}
	for _, wanted := range cases {
		if answer := verdict(wanted.standing); !strings.Contains(answer, wanted.wanted) {
			t.Errorf("%s: says %q, want it to mention %q",
				wanted.name, answer, wanted.wanted)
		}
	}
}

func TestNeitherActionRunsWithoutElevation(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		// Running the release here would take a real kill switch off the machine.
		t.Skip("elevated, and this test must not be what unblocks a machine")
	}

	for _, action := range []string{"status", "release"} {
		if err := killSwitch(action); !errors.Is(err, errNotElevated) {
			t.Errorf("%s refused with %v, want the one that says what to do about it",
				action, err)
		}
	}
}
