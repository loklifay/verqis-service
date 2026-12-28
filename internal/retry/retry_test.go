package retry

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestOneAttemptWaitsAtATimeEachLaterUpToTheBound(t *testing.T) {
	const first, last = time.Second, 5 * time.Second
	var waits []time.Duration
	paced := Paced{Schedule: func(wait time.Duration, _ func()) { waits = append(waits, wait) }}

	if wait := paced.After(first, last, nil); wait != first {
		t.Errorf("the first attempt waits %v, want %v", wait, first)
	}
	if wait := paced.After(first, last, nil); wait != 0 {
		t.Errorf("an attempt beside the one waiting was given %v", wait)
	}
	for range 4 {
		paced.Started()
		paced.After(first, last, nil)
	}
	paced.Started()
	paced.Settled()
	paced.After(first, last, nil)

	want := []time.Duration{first, 2 * time.Second, 4 * time.Second, last, last, first}
	if !slices.Equal(waits, want) {
		t.Errorf("waits = %v, want %v", waits, want)
	}
}

func TestAnAttemptRunsOnATimerOfItsOwn(t *testing.T) {
	ran := make(chan struct{})
	var paced Paced

	paced.After(time.Millisecond, time.Millisecond, func() { close(ran) })

	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the attempt never ran")
	}
}

func TestAChangeIsInsistedOnUntilItGoesThroughOrTheTimesAreOver(t *testing.T) {
	refused := errors.New("refused")
	for name, test := range map[string]struct {
		refusals int
		want     error
		waits    []time.Duration
	}{
		"at once":      {0, nil, nil},
		"on the third": {2, nil, []time.Duration{time.Second, 2 * time.Second}},
		"never":        {9, refused, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}},
	} {
		t.Run(name, func(t *testing.T) {
			var waits []time.Duration
			left := test.refusals

			err := Insist(4, time.Second, func(wait time.Duration) { waits = append(waits, wait) }, func() error {
				if left == 0 {
					return nil
				}
				left--
				return refused
			})

			if !errors.Is(err, test.want) || !slices.Equal(waits, test.waits) {
				t.Errorf("answered %v after %v, want %v after %v", err, waits, test.want, test.waits)
			}
		})
	}
}
