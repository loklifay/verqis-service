package killswitch

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"verqis-service/internal/within"
)

func TestASessionThatHasEndedInstallsNoGuard(t *testing.T) {
	var turn guardTurn
	installed := false

	err := turn.install(func() bool { return false }, func() error { installed = true; return nil })
	if !errors.Is(err, ErrSessionGone) {
		t.Errorf("install() = %v, want %v", err, ErrSessionGone)
	}
	if installed {
		t.Error("the guard of a session that had ended went in over the next one's")
	}
}

func TestAReleaseWaitsForTheInstallInFlight(t *testing.T) {
	var turn guardTurn
	installing := make(chan struct{})
	finish := make(chan struct{})
	installed := false
	go func() {
		_ = turn.install(func() bool { return true }, func() error {
			close(installing)
			<-finish
			installed = true
			return nil
		})
	}()
	within.Receive(t, installing, "the install starting")

	released := make(chan bool)
	go turn.release(func() { released <- installed })
	select {
	case <-released:
		t.Fatal("the release ran beside an install")
	case <-time.After(50 * time.Millisecond):
	}

	close(finish)
	select {
	case found := <-released:
		if !found {
			t.Error("the release did not find what the install put in")
		}
	case <-time.After(2 * time.Second):
		t.Error("the release outlived the install it was waiting for")
	}
}

func TestALateReleaseLeavesTheNextSessionsSet(t *testing.T) {
	var turn guardTurn
	var generation atomic.Int32
	generation.Store(1)
	installing := make(chan struct{})
	finish := make(chan struct{})
	go func() {
		_ = turn.install(func() bool { return true }, func() error {
			close(installing)
			<-finish
			return nil
		})
	}()
	within.Receive(t, installing, "the install starting")

	released := make(chan bool, 1)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		turn.releaseFor(func() bool { return generation.Load() == 1 }, func() { released <- true })
	}()
	// The next session's set goes in while the old session's release waits its turn.
	generation.Store(2)
	close(finish)

	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the release of a session that had ended never returned")
	}
	select {
	case <-released:
		t.Error("the release of a session that had ended took the next one's set down")
	default:
	}
}

func TestAReleaseOfTheRunningSessionTakesItsSetDown(t *testing.T) {
	var turn guardTurn
	released := false

	turn.releaseFor(func() bool { return true }, func() { released = true })

	if !released {
		t.Error("the running session's release left its set standing")
	}
}
