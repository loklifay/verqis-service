package tunnel

import (
	"errors"
	"testing"
	"time"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/splittunnel"
)

func TestAnIncludingSessionHandsTheKillSwitchTheUsersProgramsAlone(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.config = []byte(withApps("1", `"C:/Program Files/App/app.exe"`))

	state := manager.killSwitchStateOf(&standing{})

	if len(state.Apps.Chosen) != 1 || state.Apps.Chosen[0] != "C:/Program Files/App/app.exe" {
		t.Errorf("chosen %v, want the one program without the client's own", state.Apps.Chosen)
	}
	if !state.Apps.Driver {
		t.Error("the driver was not named")
	}
}

func TestAnExcludingSessionPutsTheKillSwitchBesideTheDriver(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.config = []byte(withApps("2", `"C:/Program Files/App/app.exe"`))

	state := manager.killSwitchStateOf(&standing{})

	if len(state.Apps.Chosen) != 0 || !state.Apps.Driver {
		t.Errorf("apps %+v, want the machine-wide set beside the driver", state.Apps)
	}
}

func TestASessionWithoutAListLeavesTheKillSwitchAsItWas(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Strict)
	manager.config = []byte(awgClientJSON())

	if state := manager.killSwitchStateOf(&standing{}); state.Apps.Driver || len(state.Apps.Chosen) != 0 {
		t.Errorf("apps %+v, want none", state.Apps)
	}
}

func TestAPolicyWaitsForTheAdapterRatherThanFailing(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	manager.config = []byte(withApps("1", `"C:/Program Files/App/app.exe"`))
	source := &standing{}
	manager.active = source

	if err := manager.applyAppSplit(source, manager.sessions); err != nil {
		t.Errorf("applying before the adapter is known failed with %v, "+
			"which takes the session down; the adapter brings the policy itself", err)
	}
}

// stopping says when the manager took it down, from whichever goroutine did.
type stopping struct {
	standing
	stopped chan struct{}
}

func (s *stopping) Stop() { close(s.stopped) }

// The original reports such a session disconnected and leaves it carrying the
// excluded programs (upstream #3263).
func TestADriverThatFailsTakesTheSessionDownAndSaysSo(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	session := &stopping{standing: standing{state: StateConnected}, stopped: make(chan struct{})}
	manager.active = session
	var reported error
	manager.OnError = func(failure error) { reported = failure }

	manager.failSplitTunnel(errors.New("the driver is not running"), manager.sessions)

	if !errors.Is(reported, ErrSplitTunnel) {
		t.Errorf("reported %v, want the split tunnel named", reported)
	}
	select {
	case <-session.stopped:
	case <-time.After(resumeGrace):
		t.Fatal("the session stayed up")
	}
}

// adapted is a session whose adapter exists, so a policy would go to the driver.
type adapted struct{ stopping }

func (a *adapted) adapterLUID() uint64 { return 7 }

// A watch's answer lands after the next session of the same engine came up.
func TestAWordAboutAnEarlierSessionLeavesTheNextOneAlone(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	manager.config = []byte(withApps("1", `"C:/Program Files/App/app.exe"`))
	session := &adapted{stopping{standing: standing{state: StateConnected}, stopped: make(chan struct{})}}
	manager.active = session
	earlier := manager.sessions
	manager.sessions++
	var reported error
	manager.OnError = func(failure error) { reported = failure }

	if err := manager.applyAppSplit(session, earlier); err != nil || manager.appSplitWatch != nil {
		t.Errorf("the earlier session's policy went to the driver: %v, watch %v", err, manager.appSplitWatch)
	}
	manager.failSplitTunnel(errAppSplitLost, earlier)

	if reported != nil {
		t.Errorf("reported %v for a session already gone", reported)
	}
	select {
	case <-session.stopped:
		t.Fatal("the next session was taken down")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestANetworkArrivingReachesThePolicyOfASessionStillConnecting(t *testing.T) {
	for _, state := range []State{StateConnecting, StateConnected} {
		manager, _ := pausedManager(t, killswitch.Off)
		t.Cleanup(manager.stopAppSplitWatch)
		manager.config = []byte(withApps("2", `"C:/Program Files/App/app.exe"`))
		manager.active = &adapted{stopping{standing: standing{state: state}, stopped: make(chan struct{})}}
		standIn(manager, trustedNetwork)
		manager.settled = trustedNetwork
		plans := 0
		manager.putSplit = func(splittunnel.Plan) error { plans++; return nil }

		manager.onNetworkSettled()

		if plans != 1 {
			t.Errorf("%v: the policy was put %d times for the network that settled", state, plans)
		}
	}
}

// The poll runs every [appSplitEvery], so these end before it ticks: what is held is which session a watch belongs to.
func TestAWatchIsKeptForItsSessionAndReplacedByAnother(t *testing.T) {
	manager, _ := pausedManager(t, killswitch.Off)
	t.Cleanup(manager.stopAppSplitWatch)
	engine, other := &standing{}, &standing{}

	manager.watchAppSplit(engine, 1)
	first := manager.appSplitWatch
	manager.watchAppSplit(engine, 1)
	if manager.appSplitWatch != first {
		t.Fatal("the same session's watch was replaced")
	}
	if !manager.watching(first) {
		t.Fatal("the watch kept is not the one in force")
	}

	for name, replace := range map[string]func(){
		"the next session of the engine": func() { manager.watchAppSplit(engine, 2) },
		"another engine":                 func() { manager.watchAppSplit(other, 2) },
	} {
		before := manager.appSplitWatch
		replace()
		now := manager.appSplitWatch
		if now == before || now == nil {
			t.Errorf("%s did not replace the watch", name)
			continue
		}
		select {
		case <-before.stop:
		default:
			t.Errorf("%s left the earlier watch running", name)
		}
		if manager.watching(before) || !manager.watching(now) {
			t.Errorf("%s did not make its watch the one in force", name)
		}
	}

	last := manager.appSplitWatch
	manager.stopAppSplitWatch()
	select {
	case <-last.stop:
	default:
		t.Error("stopping the watch left it running")
	}
	if manager.appSplitWatch != nil || manager.watching(last) {
		t.Error("a stopped watch was still in force")
	}
}
