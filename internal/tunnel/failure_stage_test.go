package tunnel

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"
)

func TestAStagedFailureAnswersAsItsReasonAndKeepsOnlyNumbers(t *testing.T) {
	failure := failedAt(StageEngine, ErrStartFailed,
		fmt.Errorf("creating the service for 203.0.113.7: %w", syscall.Errno(1072)))

	if !errors.Is(failure, ErrStartFailed) || failure.Error() != ErrStartFailed.Error() {
		t.Errorf("the failure answers %q, want the reason %q", failure, ErrStartFailed)
	}
	want := FailureDetail{Stage: StageEngine, SystemError: 1072}
	if got := FailureDetailOf(failure); got != want {
		t.Errorf("the detail is %+v, want %+v", got, want)
	}
}

func TestAnEngineExitIsNotTakenForASystemError(t *testing.T) {
	got := FailureDetailOf(failedAt(StageEngineExited, ErrAdapterFailed, EngineExit(3)))
	want := FailureDetail{Stage: StageEngineExited, EngineExit: 3}
	if got != want {
		t.Errorf("the detail is %+v, want %+v", got, want)
	}
}

func TestAFailureNoStageNamedHasNoDetail(t *testing.T) {
	if got := FailureDetailOf(fmt.Errorf("%w: refused", ErrStartFailed)); got != (FailureDetail{}) {
		t.Errorf("the detail is %+v, want none", got)
	}
}

func TestTheHistoryKeepsTheStageOfAFailure(t *testing.T) {
	var history sessionHistory
	history.begin(1, SessionIdentity{Protocol: "awg"}, historyStart)
	history.cause(1, EndFailed, failedAt(StageStartTimeout, ErrStartFailed, nil))
	history.close(1, historyStart.Add(2*time.Second))

	record := history.list(historyStart.Add(time.Minute))[0]
	if got := FailureDetailOf(record.Failure).Stage; got != StageStartTimeout {
		t.Errorf("the stage is %q, want %q", got, StageStartTimeout)
	}
}
