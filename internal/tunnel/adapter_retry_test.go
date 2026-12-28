package tunnel

import (
	"testing"
	"time"
)

func TestAnAdapterRefusedAtBootIsTriedAgainSoonerThanLater(t *testing.T) {
	var retry adapterRetry
	now := time.Now()

	waits := []time.Duration{}
	for {
		wait, again := retry.next(now)
		if !again {
			break
		}
		waits = append(waits, wait)
		now = now.Add(wait)
	}

	if len(waits) == 0 || waits[0] != adapterRetryFirst {
		t.Fatalf("the waits were %v, want the first to be %v", waits, adapterRetryFirst)
	}
	for step := 1; step < len(waits); step++ {
		if waits[step] < waits[step-1] || waits[step] > adapterRetryCeiling {
			t.Errorf("the waits were %v: shrinking or past the ceiling of %v", waits, adapterRetryCeiling)
		}
	}
	if last := waits[len(waits)-1]; last != adapterRetryCeiling {
		t.Errorf("the wait reached %v, want the ceiling of %v", last, adapterRetryCeiling)
	}
}

func TestAnAdapterRefusedPastTheWindowIsLeftForTheNextChange(t *testing.T) {
	var retry adapterRetry
	start := time.Now()
	retry.next(start)

	if _, again := retry.next(start.Add(adapterRetryWindow)); again {
		t.Error("kept trying past the window")
	}
}

func TestForgettingTheRefusalOpensAFreshWindow(t *testing.T) {
	var retry adapterRetry
	start := time.Now()
	retry.next(start)
	retry.next(start.Add(adapterRetryWindow))

	retry.forget()

	wait, again := retry.next(start.Add(2 * adapterRetryWindow))
	if !again || wait != adapterRetryFirst {
		t.Errorf("after forgetting: wait %v, again %v; want %v and true", wait, again, adapterRetryFirst)
	}
}
