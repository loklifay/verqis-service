package tunnel

import (
	"testing"
	"time"
)

func TestTheFirstRestartIsNotWaitedFor(t *testing.T) {
	var pacing restartPacing

	if !pacing.take(time.Now(), true) {
		t.Fatal("refused the first restart, with nothing to refuse it after")
	}
}

func TestARestartIsRefusedInsideTheWaitItLeft(t *testing.T) {
	var pacing restartPacing
	start := time.Now()

	pacing.take(start, true)

	if pacing.take(start.Add(restartCooldown-time.Second), true) {
		t.Error("raised the tunnel again inside the cooldown")
	}
	if !pacing.take(start.Add(restartCooldown+time.Second), true) {
		t.Error("kept refusing after the cooldown was over")
	}
}

func TestNothingHoldingMakesTheWaitGrow(t *testing.T) {
	var pacing restartPacing
	now := time.Now()

	waits := []time.Duration{}
	for range 5 {
		if !pacing.take(now, true) {
			t.Fatalf("refused a restart the test meant to take, after %v", waits)
		}
		waits = append(waits, pacing.wait())
		now = now.Add(pacing.wait() + time.Second)
	}

	for step := 1; step < len(waits); step++ {
		if waits[step] < waits[step-1] {
			t.Errorf("the wait shrank from %v to %v", waits[step-1], waits[step])
		}
	}
	if waits[len(waits)-1] != restartCeiling {
		t.Errorf("the wait reached %v, want the ceiling of %v", waits[len(waits)-1], restartCeiling)
	}
}

func TestTheGroundMovingStartsTheCountingOver(t *testing.T) {
	var pacing restartPacing
	now := time.Now()

	for range 4 {
		pacing.take(now, true)
		now = now.Add(pacing.wait() + time.Second)
	}
	if pacing.wait() == restartCooldown {
		t.Fatal("the test did not get the wait to grow, and proves nothing")
	}

	if !pacing.take(now, false) {
		t.Error("refused a tunnel raised over a network that changed")
	}
	if pacing.wait() != restartCooldown {
		t.Errorf("wait after the ground moved = %v, want %v", pacing.wait(), restartCooldown)
	}
}

func TestALongSpellWithoutOneIsAFreshCase(t *testing.T) {
	var pacing restartPacing
	now := time.Now()

	for range 4 {
		pacing.take(now, true)
		now = now.Add(pacing.wait() + time.Second)
	}

	if !pacing.take(now.Add(restartMemory), true) {
		t.Fatal("held a server that went away hours ago against the one that just did")
	}
	if pacing.wait() != restartCooldown {
		t.Errorf("wait on a fresh case = %v, want %v", pacing.wait(), restartCooldown)
	}
}

func TestTheWaitStartsWhereTheRestartEnded(t *testing.T) {
	var pacing restartPacing
	start := time.Now()

	pacing.take(start, true)
	pacing.done(start.Add(10 * time.Second))

	if pacing.take(start.Add(restartCooldown+time.Second), true) {
		t.Error("counted the restart itself as part of the cooldown")
	}
}

func TestForgettingLeavesNothingToRefuseTheNextRestart(t *testing.T) {
	var pacing restartPacing
	now := time.Now()

	for range 3 {
		pacing.take(now, true)
		now = now.Add(pacing.wait() + time.Second)
	}
	pacing.forget()

	if !pacing.take(now, true) {
		t.Error("a tunnel nobody was holding any more was still being counted")
	}
	if pacing.wait() != restartCooldown {
		t.Errorf("wait after forgetting = %v, want %v", pacing.wait(), restartCooldown)
	}
}
