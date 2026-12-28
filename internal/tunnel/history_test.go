package tunnel

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

var historyStart = time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)

func TestTheHistoryKeepsTheLastTenSessions(t *testing.T) {
	var history sessionHistory
	for session := 1; session <= 12; session++ {
		at := historyStart.Add(time.Duration(session) * time.Minute)
		history.begin(session, SessionIdentity{ServerID: fmt.Sprint(session)}, at)
		history.close(session, at.Add(time.Second))
	}

	records := history.list(historyStart.Add(time.Hour))
	if len(records) != sessionsKept {
		t.Fatalf("%d sessions kept, want %d", len(records), sessionsKept)
	}
	if records[0].ServerID != "3" || records[len(records)-1].ServerID != "12" {
		t.Errorf("kept %q to %q, want 3 to 12", records[0].ServerID, records[len(records)-1].ServerID)
	}
}

func TestTheRunningSessionHasNoEndAndRunsToNow(t *testing.T) {
	var history sessionHistory
	history.begin(1, SessionIdentity{ServerID: "a", Container: "amnezia-awg", Protocol: "awg"}, historyStart)
	history.noted(1, StateConnected, historyStart.Add(time.Second))
	history.counted(1, 300, 200)

	records := history.list(historyStart.Add(90 * time.Second))
	want := SessionRecord{
		ServerID: "a", Container: "amnezia-awg", Protocol: "awg",
		Started: historyStart, Lasted: 90 * time.Second, Connected: true,
		ReceivedBytes: 300, SentBytes: 200,
	}
	if len(records) != 1 || records[0] != want {
		t.Errorf("the history is %+v, want %+v", records, want)
	}
}

func TestAStepIsKeptFromTheFirstTimeItWasReached(t *testing.T) {
	var history sessionHistory
	history.begin(1, SessionIdentity{}, historyStart)
	history.reached(1, ReachedServer, historyStart)
	history.reached(1, ReachedInterface, historyStart.Add(time.Second))
	history.reached(1, ReachedInterface, historyStart.Add(time.Minute))
	history.close(1, historyStart.Add(2*time.Minute))
	history.reached(1, ReachedAnswer, historyStart.Add(3*time.Minute))

	reached := history.list(historyStart.Add(time.Hour))[0].Reached
	want := SessionReached{ReachedServer: time.Nanosecond, ReachedInterface: time.Second}
	if reached != want {
		t.Errorf("the session reached %v, want %v", reached, want)
	}
}

func TestAStartThatWaitedForANetworkIsMeasuredFromWhenItWasAsked(t *testing.T) {
	var history sessionHistory
	history.begin(1, SessionIdentity{}, historyStart.Add(time.Minute))
	history.waited(1, historyStart)
	history.reached(1, ReachedInterface, historyStart.Add(61*time.Second))

	record := history.list(historyStart.Add(time.Hour))[0]
	want := SessionReached{ReachedNetwork: time.Minute, ReachedInterface: 61 * time.Second}
	if record.Started != historyStart || record.Reached != want {
		t.Errorf("started %v and reached %v, want %v and %v", record.Started, record.Reached, historyStart, want)
	}
}

func TestTheFirstReasonGivenIsWhyTheSessionEnded(t *testing.T) {
	var history sessionHistory
	history.begin(1, SessionIdentity{}, historyStart)
	history.cause(1, EndRestarted, nil)
	history.cause(1, EndStopped, nil)
	history.noted(1, StateDisconnected, historyStart.Add(time.Minute))

	record := history.list(historyStart.Add(time.Hour))[0]
	if record.End != EndRestarted || record.Lasted != time.Minute {
		t.Errorf("the session ended %q after %v, want restarted after a minute", record.End, record.Lasted)
	}
}

func TestASessionNobodyTookDownDropped(t *testing.T) {
	var history sessionHistory
	history.begin(1, SessionIdentity{}, historyStart)
	history.begin(2, SessionIdentity{}, historyStart.Add(time.Minute))

	records := history.list(historyStart.Add(time.Hour))
	if records[0].End != EndDropped || records[0].Lasted != time.Minute {
		t.Errorf("the first session ended %q after %v, want dropped at the second's start",
			records[0].End, records[0].Lasted)
	}
	if records[1].End != "" {
		t.Errorf("the second session ended %q while still up", records[1].End)
	}
}

// The engine may say the session is down before the failure that took it down
// arrives. A stop after it must not claim the session.
func TestOnlyAFailureNamesASessionAlreadyDown(t *testing.T) {
	failure := errors.New("the engine exited")
	var history sessionHistory
	history.begin(1, SessionIdentity{}, historyStart)
	history.close(1, historyStart.Add(time.Minute))
	history.cause(1, EndStopped, nil)
	if record := history.list(historyStart)[0]; record.End != EndDropped {
		t.Fatalf("a late stop renamed the end to %q", record.End)
	}

	history.cause(1, EndFailed, failure)

	record := history.list(historyStart)[0]
	if record.End != EndFailed || !errors.Is(record.Failure, failure) {
		t.Errorf("the session ended %q with %v, want the failure", record.End, record.Failure)
	}
}

func TestTheManagerRecordsWhyEachStopTookTheSession(t *testing.T) {
	for _, test := range []struct {
		name string
		stop func(*Manager)
		want SessionEnd
	}{
		{"by hand", func(m *Manager) { m.Stop(false) }, EndStopped},
		{"for a switch", (*Manager).StopForSwitch, EndSwitched},
		{"for an errand", (*Manager).StopInterim, EndLowered},
		{"for a network rule", (*Manager).lowerUnasked, EndRule},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager, _ := managerWithOwnStores(t)
			raw := []byte(`{"protocol":"awg","sessionServerId":"s1","sessionContainer":"amnezia-awg"}`)
			claim, err := manager.beginStart(&standing{}, termsOf(raw), originAsked, manager.stopCount())
			if err != nil {
				t.Fatalf("the start was refused: %v", err)
			}
			manager.endStart(true, claim)

			test.stop(manager)
			manager.mutex.Lock()
			manager.history.noted(claim.session, StateDisconnected, time.Now())
			manager.mutex.Unlock()

			records := manager.Diagnostics().Sessions
			if len(records) != 1 {
				t.Fatalf("the history is %+v, want the one session", records)
			}
			if records[0].End != test.want || records[0].ServerID != "s1" || records[0].Container != "amnezia-awg" {
				t.Errorf("the session is %+v, want %q of s1", records[0], test.want)
			}
		})
	}
}

func TestAStartTheEngineRefusedEndsAsFailed(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	claim, err := manager.beginStart(&standing{}, termsOf(unrunnableConfig), originAsked, manager.stopCount())
	if err != nil {
		t.Fatalf("the start was refused: %v", err)
	}
	manager.endStart(false, claim)
	manager.startRefused(claim.session, ErrAdapterFailed, false)

	records := manager.Diagnostics().Sessions
	if len(records) != 1 || records[0].End != EndFailed || !errors.Is(records[0].Failure, ErrAdapterFailed) {
		t.Errorf("the history is %+v, want one session failed on the adapter", records)
	}
	if records[0].Connected {
		t.Error("a session that never came up is said to have")
	}
}

func TestTheManagerRecordsTheStepsOfAStartThatWaitedForANetwork(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	token := manager.stopCount()
	manager.released = &heldStart{token: token, since: time.Now().Add(-time.Minute)}
	engine := &standing{}
	if _, err := manager.beginStart(engine, termsOf(unrunnableConfig), originAsked, token); err != nil {
		t.Fatalf("the start was refused: %v", err)
	}

	manager.sessionReached(engine, ReachedServer)
	manager.sessionReached(&standing{}, ReachedInterface)
	manager.carry(engine, manager.sessions, Statistics{SentBytes: 148})
	if reached := manager.Diagnostics().Sessions[0].Reached; reached[ReachedAnswer] != 0 {
		t.Errorf("bytes sent alone passed for an answer: %v", reached)
	}
	manager.carry(engine, manager.sessions, Statistics{SentBytes: 148, ReceivedBytes: 92})

	reached := manager.Diagnostics().Sessions[0].Reached
	if reached[ReachedNetwork] < time.Minute || reached[ReachedServer] < reached[ReachedNetwork] ||
		reached[ReachedAnswer] < reached[ReachedServer] {
		t.Errorf("the steps are out of order: %v", reached)
	}
	if reached[ReachedInterface] != 0 {
		t.Error("the interface of another engine was taken for the session's")
	}
}
