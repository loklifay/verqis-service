package within

import (
	"sync"
	"testing"
	"testing/synctest"
)

type recorder struct {
	testing.TB
	failed string
}

func (r *recorder) Helper() {}

func (r *recorder) Fatalf(format string, args ...any) {
	r.failed = format
	panic(r)
}

func caught(run func(*recorder)) (failed string) {
	recording := &recorder{}
	defer func() {
		if recovered := recover(); recovered != recording {
			panic(recovered)
		}
		failed = recording.failed
	}()
	run(recording)
	return ""
}

func TestAValueSentIsReceived(t *testing.T) {
	channel := make(chan int, 1)
	channel <- 7

	if got := Receive(t, channel, "a seven"); got != 7 {
		t.Errorf("received %d, want 7", got)
	}
}

func TestAnEventThatNeverComesFailsTheWaitInsteadOfHangingIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		if caught(func(r *recorder) { Receive(r, make(chan int), "a seven") }) == "" {
			t.Error("a receive from a channel nobody sends on did not fail")
		}
		if caught(func(r *recorder) { Send(r, make(chan int), 1, "a taker") }) == "" {
			t.Error("a send to a channel nobody reads did not fail")
		}
	})
}

func TestAGroupThatNeverFinishesFailsTheWaitInsteadOfHangingIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var finished, pending sync.WaitGroup
		pending.Add(1)

		Wait(t, &finished, "a group with nothing to do")

		if caught(func(r *recorder) { Wait(r, &pending, "a worker") }) == "" {
			t.Error("a wait for a group nobody finishes did not fail")
		}
		pending.Done()
	})
}

func TestAValueSentToAReaderIsTaken(t *testing.T) {
	channel := make(chan int, 1)

	Send(t, channel, 3, "a taker")

	if got := <-channel; got != 3 {
		t.Errorf("took %d, want 3", got)
	}
}
