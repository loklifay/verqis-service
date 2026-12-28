package netstate

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestTheAnswerIsGivenOnceForAMoment(t *testing.T) {
	asked := 0
	moment := time.Unix(1, 0)
	recent := &recentState[State]{
		ask:   func(context.Context, uint64) State { asked++; return Validated },
		now:   func() time.Time { return moment },
		limit: time.Minute,
	}

	for range 12 {
		if got := recent.query(0); got != Validated {
			t.Fatalf("query() = %q, want %q", got, Validated)
		}
	}
	if asked != 1 {
		t.Fatalf("the machine was asked %d times, want once", asked)
	}
}

func TestTheAnswerIsAskedAgainOnceItIsStale(t *testing.T) {
	answer := Validated
	moment := time.Unix(1, 0)
	recent := &recentState[State]{
		ask:   func(context.Context, uint64) State { return answer },
		now:   func() time.Time { return moment },
		limit: time.Minute,
	}

	recent.query(0)
	answer = Unvalidated

	moment = moment.Add(answerStands - time.Millisecond)
	if got := recent.query(0); got != Validated {
		t.Fatalf("query() = %q before the answer went stale, want %q", got, Validated)
	}

	moment = moment.Add(time.Millisecond)
	if got := recent.query(0); got != Unvalidated {
		t.Fatalf("query() = %q once the answer went stale, want %q", got, Unvalidated)
	}
}

func TestAnotherAdapterLeftOutIsAskedAgain(t *testing.T) {
	var excluded []uint64
	moment := time.Unix(1, 0)
	recent := &recentState[State]{
		ask:   func(_ context.Context, exclude uint64) State { excluded = append(excluded, exclude); return Validated },
		now:   func() time.Time { return moment },
		limit: time.Minute,
	}

	recent.query(0)
	recent.query(7)
	recent.query(7)

	if len(excluded) != 2 || excluded[0] != 0 || excluded[1] != 7 {
		t.Fatalf("the machine was asked leaving out %v, want [0 7]", excluded)
	}
}

func TestAMachineThatDoesNotAnswerIsUnknownInTime(t *testing.T) {
	var asked atomic.Int32
	release := make(chan struct{})
	recent := &recentState[State]{
		ask: func(context.Context, uint64) State {
			asked.Add(1)
			<-release
			return Validated
		},
		now:   time.Now,
		limit: 20 * time.Millisecond,
	}

	for range 3 {
		if got := recent.query(0); got != Unknown {
			t.Fatalf("query() = %q while the machine hangs, want %q", got, Unknown)
		}
	}
	if got := asked.Load(); got != 1 {
		t.Fatalf("the machine was asked %d times while one question hung, want once", got)
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for recent.query(0) != Validated {
		if time.Now().After(deadline) {
			t.Fatal("the answer that came late was never given")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAQuestionCutShortIsAskedAgain(t *testing.T) {
	var asked atomic.Int32
	recent := &recentState[State]{
		ask: func(ctx context.Context, _ uint64) State {
			if asked.Add(1) == 1 {
				<-ctx.Done()
				return Unknown
			}
			return Validated
		},
		now:   time.Now,
		limit: 20 * time.Millisecond,
	}

	if got := recent.query(0); got != Unknown {
		t.Fatalf("query() = %q while the first question hangs, want %q", got, Unknown)
	}
	deadline := time.Now().Add(2 * time.Second)
	for recent.query(0) != Validated {
		if time.Now().After(deadline) {
			t.Fatalf("the question was not asked again after the deadline: asked %d times", asked.Load())
		}
		time.Sleep(time.Millisecond)
	}
}
