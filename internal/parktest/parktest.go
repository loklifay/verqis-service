// Package parktest tells a test that a goroutine has reached the mutex it has to wait for,
// which neither a real pause nor synctest can: the latter does not count such a wait as one.
package parktest

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// Parked says whether a goroutine inside [frame] waits for a sync.Mutex.
func Parked(frame string) bool {
	buffer := make([]byte, 4<<20)
	traces := string(buffer[:runtime.Stack(buffer, true)])
	for trace := range strings.SplitSeq(traces, "\n\n") {
		header, _, _ := strings.Cut(trace, "\n")
		if strings.Contains(header, "[sync.Mutex.Lock") && strings.Contains(trace, frame) {
			return true
		}
	}
	return false
}

// Wait returns once a goroutine inside [frame] waits for a mutex or [gone] has closed.
func Wait(t testing.TB, frame string, gone <-chan struct{}) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !Parked(frame); time.Sleep(time.Millisecond) {
		select {
		case <-gone:
			return
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("nothing in %s waited", frame)
		}
	}
}
