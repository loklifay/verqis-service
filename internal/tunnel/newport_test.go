package tunnel

import (
	"testing"
	"time"
)

var portWatchStart = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

func TestASessionThatSendsAndHearsNothingGoesOnANewPort(t *testing.T) {
	var watch portWatch
	handshake := portWatchStart.Add(-time.Minute)
	watch.due(portWatchStart, 1000, 0, handshake, false)

	if watch.due(portWatchStart.Add(stallFor-time.Second), 1000, stallBytes, handshake, false) {
		t.Error("moved before the stall had lasted")
	}
	if !watch.due(portWatchStart.Add(stallFor), 1000, stallBytes, handshake, false) {
		t.Error("stayed after the stall had lasted with its bytes sent")
	}
}

func TestAnythingHeardPutsTheStallBack(t *testing.T) {
	var watch portWatch
	handshake := portWatchStart.Add(-time.Minute)
	watch.due(portWatchStart, 1000, 0, handshake, false)
	watch.due(portWatchStart.Add(stallFor/2), 1001, stallBytes/2, handshake, false)

	if watch.due(portWatchStart.Add(stallFor), 1001, stallBytes, handshake, false) {
		t.Error("moved although something arrived within the stall")
	}
}

func TestASessionStillComingUpStaysOnItsPort(t *testing.T) {
	var watch portWatch
	watch.due(portWatchStart, 0, 0, time.Time{}, false)

	if watch.due(portWatchStart.Add(time.Minute), 0, 10*stallBytes, time.Time{}, true) {
		t.Error("moved a session that has not had a handshake yet")
	}
}

func TestAMoveWaitsOutTheRetryCycleBeforeTheNext(t *testing.T) {
	var watch portWatch
	handshake := portWatchStart.Add(-time.Minute)
	watch.due(portWatchStart, 1000, 0, handshake, false)
	moved := portWatchStart.Add(stallFor)
	watch.due(moved, 1000, stallBytes, handshake, false)

	if watch.due(moved.Add(newPortSpacing-time.Second), 1000, 3*stallBytes, handshake, false) {
		t.Error("moved again within the retry cycle")
	}
	if !watch.due(moved.Add(newPortSpacing), 1000, 4*stallBytes, handshake, false) {
		t.Error("stayed after the retry cycle with the stall still on")
	}
}

func TestAWakePastTheKeysMovesAtOnce(t *testing.T) {
	var watch portWatch
	watch.due(portWatchStart, 1000, 0, portWatchStart.Add(-time.Minute), false)

	if watch.due(portWatchStart, 1000, 0, portWatchStart.Add(-keysExpire/2), true) {
		t.Error("moved after a wake within the keys' life")
	}
	if !watch.due(portWatchStart, 1000, 0, portWatchStart.Add(-2*keysExpire), true) {
		t.Error("stayed after a wake past the keys' life")
	}
}

func TestCountersStartedOverAreNoStall(t *testing.T) {
	var watch portWatch
	handshake := portWatchStart.Add(-time.Minute)
	watch.due(portWatchStart, 1000, 5*stallBytes, handshake, false)

	if watch.due(portWatchStart.Add(2*stallFor), 1000, 10, handshake, false) {
		t.Error("counters that went back read as bytes sent")
	}
}
