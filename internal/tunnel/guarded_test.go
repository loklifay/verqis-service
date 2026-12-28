package tunnel

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/netrules"
	"verqis-service/internal/within"
)

// carriedUnder has a connected session of [config] under [mode], with what the manager raises by itself.
func carriedUnder(t *testing.T, mode killswitch.Mode, config string) (*Manager, *standing, *recordingFilters, chan startOrigin) {
	t.Helper()
	manager, filters := pausedManager(t, mode)
	manager.active = nil
	raised := make(chan startOrigin, 4)
	manager.startUnattended = func(_ []byte, origin startOrigin, _ int) error {
		raised <- origin
		return nil
	}
	session := &standing{}
	raisedOn(t, manager, session)
	manager.mutex.Lock()
	manager.config = []byte(config)
	manager.mutex.Unlock()
	manager.noteTunnelState(session, StateConnected)
	return manager, session, filters, raised
}

const manualConfig = `{"protocol":"awg","hostName":"198.51.100.7","reconnectOnNetworkChange":false}`

var errEngineGone = failedAt(StageEngineExited, ErrStartFailed, nil)

// breaks is the engine ending a session by itself: the reason first, the state after.
func breaks(manager *Manager, session *standing) {
	session.set(StateDisconnecting)
	manager.noteFailure(session, errEngineGone)
	session.set(StateDisconnected)
	manager.noteTunnelState(session, StateDisconnected)
}

func TestABrokenSessionIsRaisedAgainBehindTheClosedSoftMode(t *testing.T) {
	manager, session, filters, raised := carriedUnder(t, killswitch.Soft, sampleConfig)

	breaks(manager, session)

	if origin := within.Receive(t, raised, "the broken session raised again"); origin != originRestart {
		t.Errorf("raised as %v, want a restart", origin)
	}
	if !slices.Equal(filters.events, []string{"block"}) {
		t.Errorf("the filters went %v over a broken session, want a block", filters.events)
	}
}

func TestABrokenSessionWithNoReconnectingStaysClosedUntilAStop(t *testing.T) {
	manager, session, filters, raised := carriedUnder(t, killswitch.Soft, manualConfig)

	breaks(manager, session)

	expectNothingRaised(t, raised)
	if !slices.Equal(filters.events, []string{"block"}) {
		t.Fatalf("the filters went %v over a broken session, want a block", filters.events)
	}

	manager.Stop(false)

	if !slices.Equal(filters.events, []string{"block", "release"}) {
		t.Errorf("the filters went %v once stopped by hand", filters.events)
	}
}

func TestADriverFailureUnderASessionKeepsTheSoftModeClosed(t *testing.T) {
	manager, session, filters, raised := carriedUnder(t, killswitch.Soft, sampleConfig)

	manager.failSplitTunnel(errors.New("the driver is not running"), manager.sessions)

	within.Receive(t, raised, "the session raised again")
	manager.noteTunnelState(session, StateDisconnected)
	if !slices.Equal(filters.events, []string{"block"}) {
		t.Errorf("the filters went %v over a driver failure, want a block", filters.events)
	}
}

func TestAFailedStartStaysClosedOnlyAfterASessionThatCarried(t *testing.T) {
	for _, test := range []struct {
		name    string
		carried bool
		want    killswitch.State
	}{
		{"after a broken session", true, killswitch.StateBlocking},
		{"the first one", false, killswitch.StateWaiting},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, session, _, _ := carriedUnder(t, killswitch.Soft, manualConfig)
			if test.carried {
				breaks(manager, session)
			} else {
				manager.Stop(false)
				manager.noteTunnelState(session, StateDisconnected)
			}
			next := &standing{}
			raisedOn(t, manager, next)

			breaks(manager, next)

			if state := manager.killSwitch.State(); state != test.want {
				t.Errorf("the kill switch is %v, want %v", state, test.want)
			}
		})
	}
}

func TestAServerSwitchThatFailsStaysClosedUnderTheSoftMode(t *testing.T) {
	manager, session, filters, _ := carriedUnder(t, killswitch.Soft, sampleConfig)
	manager.StopForSwitch()
	manager.noteTunnelState(session, StateDisconnected)

	_ = manager.Start(unrunnableConfig)

	if slices.Contains(filters.events, "release") || manager.killSwitch.State() != killswitch.StateBlocking {
		t.Errorf("the filters went %v for a switch whose start failed", filters.events)
	}
}

func TestAnErrandOpensTheNetworkOnlyFromUnderASessionUp(t *testing.T) {
	for _, test := range []struct {
		name   string
		broken bool
		want   killswitch.State
	}{
		{"a session up", false, killswitch.StateWaiting},
		{"a broken session", true, killswitch.StateBlocking},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, session, _, _ := carriedUnder(t, killswitch.Soft, manualConfig)
			if test.broken {
				breaks(manager, session)
			}

			manager.StopInterim()
			manager.noteTunnelState(session, StateDisconnected)

			if state := manager.killSwitch.State(); state != test.want {
				t.Errorf("the kill switch is %v, want %v", state, test.want)
			}
		})
	}
}

func TestAPauseOpensWhatABrokenSessionClosed(t *testing.T) {
	manager, session, filters, _ := carriedUnder(t, killswitch.Soft, manualConfig)
	breaks(manager, session)

	if err := manager.Pause(time.Now().Add(time.Hour), false); err != nil {
		t.Fatalf("the pause was refused: %v", err)
	}

	if !slices.Equal(filters.events, []string{"block", "release"}) {
		t.Errorf("the filters went %v over a pause", filters.events)
	}
}

func TestATrustedNetworkOpensWhatABrokenSessionClosed(t *testing.T) {
	manager, session, filters, _ := carriedUnder(t, killswitch.Soft, manualConfig)
	breaks(manager, session)
	stateRules(manager, netrules.Rules{Trusted: []netrules.Place{{Fingerprint: trustedNetwork}}})

	standIn(manager, trustedNetwork)
	manager.onNetworkSettled()

	if !slices.Equal(filters.events, []string{"block", "release"}) {
		t.Errorf("the filters went %v in a trusted network", filters.events)
	}
}

// The window states its mode again at every launch.
func TestOnlyAnotherModeOpensWhatABrokenSessionClosed(t *testing.T) {
	resolvers := []string{"1.1.1.1"}
	manager, session, _, _ := carriedUnder(t, killswitch.Soft, manualConfig)
	breaks(manager, session)

	_ = manager.SetKillSwitch(string(killswitch.Soft), resolvers, nil)
	if state := manager.killSwitch.State(); state != killswitch.StateBlocking {
		t.Fatalf("the kill switch is %v after its mode was stated again", state)
	}

	_ = manager.SetKillSwitch(string(killswitch.Off), nil, nil)
	_ = manager.SetKillSwitch(string(killswitch.Soft), resolvers, nil)
	if state := manager.killSwitch.State(); state != killswitch.StateWaiting {
		t.Errorf("the kill switch is %v after it was turned off and on with no tunnel", state)
	}
}

func TestTheWaitBeforeTheNextTryIsTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, session, _, raised := carriedUnder(t, killswitch.Soft, sampleConfig)
		manager.watch = watchNetworkBy(func(func(), func()) (func(), error) { return func() {}, nil },
			networkTiming, manager.networkSettled, manager.networkUnheard, func(time.Duration) {})
		defer manager.stopNetworkWatch()
		breaks(manager, session)
		<-raised
		raisedOn(t, manager, session)
		manager.noteTunnelState(session, StateConnected)

		breaks(manager, session)
		time.Sleep(10 * time.Second)

		told := manager.Snapshot()
		if told.RetryLeft != 20*time.Second || told.RetryWait != restartCooldown || !told.NetworkHeld {
			t.Errorf("told %v of %v, the network held: %v", told.RetryLeft, told.RetryWait, told.NetworkHeld)
		}

		manager.Stop(false)

		if told = manager.Snapshot(); told.RetryLeft != 0 || told.RetryWait != 0 || told.NetworkHeld {
			t.Errorf("told %v of %v after a stop, the network held: %v", told.RetryLeft, told.RetryWait, told.NetworkHeld)
		}
	})
}
