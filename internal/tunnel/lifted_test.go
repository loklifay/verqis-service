package tunnel

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/within"
)

func TestAStopThatOpensTheNetworkLiftsTheStrictMode(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	manager.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, nil)

	manager.Stop(true)

	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode after the stop = %q, want %q", mode, killswitch.Off)
	}
	if !manager.Snapshot().KillSwitchLifted {
		t.Error("the snapshot did not say the mode was lifted")
	}
	// A reboot meanwhile must find the mode that was chosen.
	if saved, _ := manager.killSwitchStore.Load(); saved.Mode != killswitch.Strict {
		t.Errorf("mode written down = %q, want %q", saved.Mode, killswitch.Strict)
	}
}

func TestTheHistoryTellsWhatTheModeWasLiftedFor(t *testing.T) {
	for want, open := range map[killswitch.Cause]func(*Manager) error{
		killswitch.CauseLiftedForPause: func(m *Manager) error { return m.Pause(time.Now().Add(time.Hour), true) },
		killswitch.CauseLiftedForStop:  func(m *Manager) error { m.Stop(true); return nil },
	} {
		t.Run(string(want), func(t *testing.T) {
			manager, _ := pausedManager(t, killswitch.Strict)
			if err := open(manager); err != nil {
				t.Fatal(err)
			}

			history := manager.killSwitch.Report().History
			if last := history[len(history)-1]; last.Cause != want || last.State != killswitch.StateOff {
				t.Errorf("the last move is %q to %q, want %q", last.Cause, last.State, want)
			}
		})
	}
}

func TestTheNextStartPutsTheLiftedModeBack(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.Stop(true)

	// The protocol is one nothing runs, so the start stops at choosing a backend.
	_ = manager.Start(unrunnableConfig)

	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode after the start = %q, want %q", mode, killswitch.Strict)
	}
	if _, allowed := manager.killSwitch.Choice(); len(allowed) != 1 {
		t.Errorf("restored with %d allowed resolvers, want 1", len(allowed))
	}
	if manager.Snapshot().KillSwitchLifted {
		t.Error("the snapshot still says the mode is lifted")
	}
}

func TestAPlainStopPutsTheLiftedModeBack(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.Stop(true)

	manager.Stop(false)

	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode after the second stop = %q, want %q", mode, killswitch.Strict)
	}
}

func TestRestatingTheLiftedModeKeepsTheNetworkOpen(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.Stop(true)

	manager.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, nil)

	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode after restating it = %q, want %q", mode, killswitch.Off)
	}
	_ = manager.Start(unrunnableConfig)
	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode after the start = %q, want %q", mode, killswitch.Strict)
	}
}

func TestAModeChosenWhileLiftedOutlivesTheLift(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.Stop(true)

	manager.SetKillSwitch(string(killswitch.Soft), []string{"9.9.9.9"}, nil)
	_ = manager.Start(unrunnableConfig)

	if mode := manager.killSwitch.Mode(); mode != killswitch.Soft {
		t.Errorf("mode after the start = %q, want %q", mode, killswitch.Soft)
	}
}

func TestProgramsChosenWhileLiftedAreWrittenDown(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.Stop(true)

	chosen := []string{`C:\Games\game.exe`}
	if err := manager.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, chosen); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
		t.Errorf("mode after restating it = %q, want %q", mode, killswitch.Off)
	}
	saved, _ := manager.killSwitchStore.Load()
	if saved.Mode != killswitch.Strict || !slices.Equal(saved.Chosen, chosen) {
		t.Errorf("written down %q with %v, want %q with %v", saved.Mode, saved.Chosen, killswitch.Strict, chosen)
	}
}

func TestAStopWithNoModeLiftsNothing(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Off)

	manager.Stop(true)

	if manager.Snapshot().KillSwitchLifted {
		t.Error("a stop with no mode chosen said it lifted one")
	}
	if got := filters.events; len(got) != 0 {
		t.Errorf("filters did %v, want nothing", got)
	}
}

func TestAStoredModeThatCannotBeReadKeepsTheFiltersStanding(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Off)
	filters.standing = killswitch.Persisted{Filters: 31}
	path := filepath.Join(t.TempDir(), "killswitch.json")
	if err := os.WriteFile(path, []byte(`{"mode":"str`), 0o600); err != nil {
		t.Fatalf("could not write: %v", err)
	}
	manager.killSwitchStore = killswitch.NewStore(path)

	manager.RestoreKillSwitch()

	if len(filters.events) != 0 {
		t.Errorf("the filters saw %v, want them left alone", filters.events)
	}
	if state := manager.killSwitch.State(); state != killswitch.StateKept {
		t.Errorf("the state is %s, want %s", state, killswitch.StateKept)
	}
}

// unreadKillSwitch restores the mode out of a store that would not read and
// answers the read owed for later, with the store put back.
func unreadKillSwitch(t *testing.T, manager *Manager, stored killswitch.Mode) (reread func() bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "killswitch.json")
	manager.killSwitchStore = killswitch.NewStore(path)
	if err := manager.killSwitchStore.Save(killswitch.Saved{Mode: stored}); err != nil {
		t.Fatal(err)
	}
	manager.reread = func(read func() bool) { reread = read }
	unblock := blockPath(t, path)
	manager.RestoreKillSwitch()
	if reread == nil {
		t.Fatal("nothing is going to read the mode again")
	}
	unblock()
	return reread
}

func TestAStoredModeThatWouldNotReadIsTakenOnceItReads(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	reread := unreadKillSwitch(t, manager, killswitch.Soft)

	if !reread() {
		t.Fatal("a store that reads was asked for again")
	}
	if mode := manager.killSwitch.Mode(); mode != killswitch.Soft {
		t.Errorf("mode = %q, want the stored one", mode)
	}
}

func TestAModeChosenWhileTheStoredOneWouldNotReadIsKept(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	reread := unreadKillSwitch(t, manager, killswitch.Soft)
	_ = manager.SetKillSwitch(string(killswitch.Strict), nil, nil)
	if err := manager.killSwitchStore.Save(killswitch.Saved{Mode: killswitch.Soft}); err != nil {
		t.Fatal(err)
	}

	reread()

	if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
		t.Errorf("mode = %q, want the one the client chose", mode)
	}
}

// interruptedStop runs [during] once while the stop is under way, as a second
// client would between the stop's two steps.
type interruptedStop struct {
	standing
	during func()
}

func (s *interruptedStop) Stop() {
	s.set(StateDisconnected)
	if during := s.during; during != nil {
		s.during = nil
		during()
	}
}

func TestALaterWordOutlivesTheLiftOfAnEarlierStop(t *testing.T) {
	later := map[string]func(*Manager){
		// Its own teardown waits for the stop under way to let go of the session.
		"a stop that keeps the network closed": func(m *Manager) {
			decided := m.decideStop(false, true, EndStopped)
			go m.finishStop(decided)
		},
		"a start": func(m *Manager) { _ = m.Start(unrunnableConfig) },
		"a chosen mode": func(m *Manager) {
			_ = m.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, nil)
		},
	}
	for name, word := range later {
		t.Run(name, func(t *testing.T) {
			manager, _ := pausedManager(t, killswitch.Off)
			manager.SetKillSwitch(string(killswitch.Strict), []string{"1.1.1.1"}, nil)
			manager.active = &interruptedStop{
				standing: standing{state: StateConnected},
				during:   func() { word(manager) },
			}

			manager.Stop(true)

			if mode := manager.killSwitch.Mode(); mode != killswitch.Strict {
				t.Errorf("mode = %q, want %q: the earlier stop lifted it last", mode, killswitch.Strict)
			}
			if manager.Snapshot().KillSwitchLifted {
				t.Error("the snapshot says a mode is lifted")
			}
		})
	}
}

func TestALateReturnWithNoPauseLeavesTheNetworkOpen(t *testing.T) {
	for name, stop := range map[string]func(*testing.T, *Manager){
		"after the stop": func(t *testing.T, m *Manager) {
			m.Stop(true)
			if err := m.ResumeNow(); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		},
		"between the steps of the stop": func(t *testing.T, m *Manager) {
			m.active = &interruptedStop{
				standing: standing{state: StateConnected},
				during: func() {
					if err := m.ResumeNow(); err != nil {
						t.Errorf("unexpected error: %v", err)
					}
				},
			}
			m.Stop(true)
		},
	} {
		t.Run(name, func(t *testing.T) {
			manager, _ := pausedManager(t, killswitch.Strict)
			manager.startUnattended = func([]byte, startOrigin, int) error {
				t.Error("the return raised the stopped tunnel")
				return nil
			}

			stop(t, manager)

			if mode := manager.killSwitch.Mode(); mode != killswitch.Off {
				t.Errorf("mode = %q, want the network the stop opened", mode)
			}
			if !manager.Snapshot().KillSwitchLifted {
				t.Error("the snapshot does not say the mode is lifted")
			}
		})
	}
}

func TestAStopForASwitchHoldsTheNetworkClosedWithTheModeOff(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Off)

	manager.StopForSwitch()

	if !slices.Equal(filters.events, []string{"block"}) {
		t.Errorf("the filters went %v for a server switch, want a block", filters.events)
	}
}

func TestAStartThatFailsAfterASwitchOpensTheNetwork(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Off)
	manager.StopForSwitch()

	_ = manager.Start(unrunnableConfig)

	if !slices.Equal(filters.events, []string{"block", "release"}) {
		t.Errorf("the filters went %v for a switch whose start failed", filters.events)
	}
}

func TestAPlainStopEndsASwitchHold(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Soft)
	manager.StopForSwitch()

	manager.Stop(false)

	if !slices.Equal(filters.events, []string{"block", "release"}) {
		t.Errorf("the filters went %v when the switch was given up", filters.events)
	}
}

// restartingUnderSoft has a session going down for a restart under the soft mode.
func restartingUnderSoft(t *testing.T) (*Manager, *standing, *recordingFilters) {
	t.Helper()
	manager, filters := pausedManager(t, killswitch.Soft)
	manager.active = nil
	session := &standing{}
	raisedOn(t, manager, session)
	manager.noteTunnelState(session, StateConnected)
	if _, taken := manager.decideRestart(owedStart{}, nil, nil, "a test", false); !taken {
		t.Fatal("the restart was refused")
	}
	session.set(StateDisconnected)
	manager.noteTunnelState(session, StateDisconnected)
	return manager, session, filters
}

func TestARestartHoldsTheSoftModeClosed(t *testing.T) {
	manager, session, filters := restartingUnderSoft(t)
	if !slices.Equal(filters.events, []string{"block"}) {
		t.Fatalf("the filters went %v while the tunnel was raised again, want a block", filters.events)
	}

	manager.mutex.Lock()
	manager.origin, manager.originToken = originRestart, manager.intent
	manager.mutex.Unlock()
	manager.noteFailure(session, ErrHandshakeTimeout)
	if !slices.Equal(filters.events, []string{"block"}) {
		t.Errorf("the filters went %v with the restart still owed", filters.events)
	}

	manager.noteFailure(session, ErrInvalidConfig)
	if !slices.Equal(filters.events, []string{"block"}) {
		t.Errorf("the filters went %v for a restart nobody asks again", filters.events)
	}
}

func TestWhatEndsARestartOpensTheSoftMode(t *testing.T) {
	for name, end := range map[string]func(*Manager){
		"a stop":            func(m *Manager) { m.Stop(false) },
		"a trusted network": (*Manager).lowerUnasked,
	} {
		t.Run(name, func(t *testing.T) {
			manager, session, filters := restartingUnderSoft(t)

			end(manager)
			manager.noteTunnelState(session, StateDisconnected)

			if !slices.Equal(filters.events, []string{"block", "release"}) {
				t.Errorf("the filters went %v, want the hold let go", filters.events)
			}
		})
	}
}

// The stop arrives between the look at the restart and the hold made for it.
func TestAStopWhileARestartIsHeldOpensTheSoftMode(t *testing.T) {
	manager, filters := pausedManager(t, killswitch.Soft)
	manager.active = nil
	session := &standing{}
	raisedOn(t, manager, session)
	if _, taken := manager.decideRestart(owedStart{}, nil, nil, "a test", false); !taken {
		t.Fatal("the restart was refused")
	}
	session.set(StateDisconnected)
	stopped := make(chan struct{})
	hold := manager.holdRestart
	manager.holdRestart = func() {
		go func() {
			defer close(stopped)
			manager.Stop(false)
		}()
		select {
		case <-stopped:
		case <-time.After(50 * time.Millisecond):
		}
		hold()
	}

	manager.noteTunnelState(session, StateDisconnected)
	within.Receive(t, stopped, "the stop to return")

	if state := manager.killSwitch.State(); state != killswitch.StateWaiting {
		t.Errorf("the kill switch is %v after the stop, the filters went %v", state, filters.events)
	}
}
