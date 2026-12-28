package tunnel

import (
	"errors"
	"slices"
	"testing"

	"verqis-service/internal/killswitch"
)

// triedManager is [pausedManager] with a trial of the strict mode under way.
func triedManager(t *testing.T) (*Manager, *recordingFilters) {
	t.Helper()
	manager, filters := pausedManager(t, killswitch.Off)
	manager.killSwitch.SetMode(killswitch.Off, []string{"9.9.9.9"})
	if err := manager.TryKillSwitch([]string{"1.1.1.1"}, nil); err != nil {
		t.Fatalf("the trial was refused: %v", err)
	}
	t.Cleanup(func() { manager.trial.end() })
	return manager, filters
}

func wantTrialOver(t *testing.T, manager *Manager, mode killswitch.Mode) {
	t.Helper()
	if got := manager.killSwitch.Mode(); got != mode {
		t.Errorf("mode after the trial = %q, want %q", got, mode)
	}
	if left := manager.Snapshot().KillSwitchTrialLeft; left != 0 {
		t.Errorf("the snapshot still gives the trial %v", left)
	}
}

func TestATrialBlocksAndWritesNothingDown(t *testing.T) {
	manager, filters := triedManager(t)

	if got := filters.events; !slices.Equal(got, []string{"block"}) {
		t.Errorf("filters did %v, want one block", got)
	}
	if left := manager.Snapshot().KillSwitchTrialLeft; left <= 0 || left > killSwitchTrialLasts {
		t.Errorf("%v left of a trial of %v", left, killSwitchTrialLasts)
	}
	if saved, err := manager.killSwitchStore.Load(); err != nil || saved.Mode != killswitch.Off {
		t.Errorf("written down %q, %v", saved.Mode, err)
	}
}

func TestATrialNobodyConfirmedReturnsToOff(t *testing.T) {
	manager, filters := triedManager(t)

	manager.trialRanOut(manager.trial.armed)

	wantTrialOver(t, manager, killswitch.Off)
	if got := filters.events; !slices.Equal(got, []string{"block", "release"}) {
		t.Errorf("filters did %v, want the block taken off", got)
	}
	if _, allowed := manager.killSwitch.Choice(); !slices.Equal(allowed, []string{"9.9.9.9"}) {
		t.Errorf("the resolvers of the off mode came back as %v", allowed)
	}
}

func TestATrialConfirmedIsNotEndedByItsOldTimer(t *testing.T) {
	manager, filters := triedManager(t)
	armed := manager.trial.armed

	if err := manager.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	manager.trialRanOut(armed)

	wantTrialOver(t, manager, killswitch.Strict)
	if slices.Contains(filters.events, "release") {
		t.Errorf("filters did %v, want no gap under the confirmation", filters.events)
	}
	if saved, _ := manager.killSwitchStore.Load(); saved.Mode != killswitch.Strict {
		t.Errorf("written down %q, want %q", saved.Mode, killswitch.Strict)
	}
}

func TestAnOldTimerLeavesTheNextTrialAlone(t *testing.T) {
	manager, _ := triedManager(t)
	armed := manager.trial.armed
	manager.EndKillSwitchTrial()
	if err := manager.TryKillSwitch(nil, nil); err != nil {
		t.Fatalf("the second trial was refused: %v", err)
	}

	manager.trialRanOut(armed)

	if got := manager.killSwitch.Mode(); got != killswitch.Strict {
		t.Errorf("mode = %q, the timer of the first trial ended the second", got)
	}
}

func TestAWindowRestatingItsOffModeLeavesTheTrialRunning(t *testing.T) {
	manager, _ := triedManager(t)

	if err := manager.SetKillSwitch(string(killswitch.Off), []string{"8.8.8.8"}, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := manager.killSwitch.Mode(); got != killswitch.Strict {
		t.Fatalf("mode = %q, the restated mode ended the trial", got)
	}

	manager.EndKillSwitchTrial()

	wantTrialOver(t, manager, killswitch.Off)
	if _, allowed := manager.killSwitch.Choice(); !slices.Equal(allowed, []string{"8.8.8.8"}) {
		t.Errorf("the resolvers restated meanwhile came back as %v", allowed)
	}
}

func TestOpeningTheNetworkEndsATrialAndOwesNothing(t *testing.T) {
	manager, _ := triedManager(t)

	manager.Stop(true)

	wantTrialOver(t, manager, killswitch.Off)
	if manager.Snapshot().KillSwitchLifted {
		t.Error("the trial was lifted and is owed back")
	}
	_ = manager.Start(unrunnableConfig)
	if got := manager.killSwitch.Mode(); got != killswitch.Off {
		t.Errorf("mode after the next start = %q, the trial came back", got)
	}
}

func TestAResetOfTheClientEndsATrial(t *testing.T) {
	manager, _ := triedManager(t)

	_ = manager.Forget()

	wantTrialOver(t, manager, killswitch.Off)
}

func TestAServiceStoppingUnderATrialLeavesTheMachineOpen(t *testing.T) {
	manager, filters := triedManager(t)

	manager.StopKillSwitch()

	if got := filters.events; !slices.Equal(got, []string{"block", "release"}) {
		t.Errorf("filters did %v, want the block taken off", got)
	}
}

func TestATrialIsRefusedWhereItHasNoOffModeToReturnTo(t *testing.T) {
	for _, test := range []struct {
		name  string
		stand func(*Manager)
	}{
		{"a mode is chosen", func(m *Manager) { m.killSwitch.SetMode(killswitch.Soft, nil) }},
		{"a mode is lifted", func(m *Manager) { m.lifted.lift(killswitch.Strict, nil) }},
		{"the stored mode is unread", func(m *Manager) { m.killSwitchUnread = true }},
		{"the session is a port", func(m *Manager) { m.active = m.proxy }},
		{"a trial runs", func(m *Manager) { _ = m.TryKillSwitch(nil, nil) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, _ := pausedManager(t, killswitch.Off)
			t.Cleanup(func() { manager.trial.end() })
			test.stand(manager)

			if err := manager.TryKillSwitch(nil, nil); !errors.Is(err, ErrTrialRefused) {
				t.Errorf("the trial answered %v", err)
			}
		})
	}
}
