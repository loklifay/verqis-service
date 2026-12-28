package splittunnel

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func fanotifyEvent(mask uint64, descriptor int32) []byte {
	event := make([]byte, eventHeader)
	binary.NativeEndian.PutUint32(event, eventHeader)
	binary.NativeEndian.PutUint64(event[eventMask:], mask)
	binary.NativeEndian.PutUint32(event[eventFd:], uint32(descriptor))
	binary.NativeEndian.PutUint32(event[eventPid:], 42)
	return event
}

func TestAFullQueueIsHeardAsMissedStarts(t *testing.T) {
	missed := 0
	events := execEvents{
		started: func(int, string) { t.Error("a start was heard without a file") },
		missed:  func() { missed++ },
	}

	dispatch(append(fanotifyEvent(unix.FAN_OPEN_EXEC, -1), fanotifyEvent(unix.FAN_Q_OVERFLOW, -1)...), events)

	if missed != 1 {
		t.Errorf("the full queue was heard %d times, want once", missed)
	}
}
