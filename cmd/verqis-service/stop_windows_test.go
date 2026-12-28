package main

import (
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func toldWhileStopping(by time.Time, stages int) []svc.Status {
	changes := make(chan svc.Status, stages+1)
	plan := reportStopping(changes, stopPlan{by: by})
	for range stages {
		plan.stageDone()
	}
	close(changes)
	var told []svc.Status
	for status := range changes {
		told = append(told, status)
	}
	return told
}

func TestEveryStageOfTheStopIsToldWithWhatIsLeftOfIt(t *testing.T) {
	told := toldWhileStopping(time.Now().Add(20*time.Second), 2)

	if len(told) != 3 {
		t.Fatalf("%d statuses were told, want the start and two stages", len(told))
	}
	for i, status := range told {
		if status.State != svc.StopPending || status.CheckPoint != uint32(i) {
			t.Errorf("status %d = %+v, want stop pending at check point %d", i, status, i)
		}
		if hint := time.Duration(status.WaitHint) * time.Millisecond; hint > 20*time.Second || hint < 19*time.Second {
			t.Errorf("status %d gave the stop %v, want the 20s left of it", i, hint)
		}
	}
}

func TestAStageAfterTheStopRanOutStillAsksForTheReset(t *testing.T) {
	told := toldWhileStopping(time.Now().Add(-time.Second), 1)

	if hint := time.Duration(told[len(told)-1].WaitHint) * time.Millisecond; hint != resetGrace {
		t.Errorf("a stage past the end of the stop asked for %v, want %v", hint, resetGrace)
	}
}
