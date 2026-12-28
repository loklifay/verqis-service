// Package within bounds the waits of a test, so an event that never comes fails
// the test with its name and does not hang the package until its timeout.
package within

import (
	"sync"
	"testing"
	"time"
)

// Bound is how long a test waits for an event that has to come at once.
const Bound = 10 * time.Second

// Receive takes the next value of [channel] and fails the test naming [event] if none comes.
func Receive[T any](t testing.TB, channel <-chan T, event string) T {
	t.Helper()
	select {
	case value := <-channel:
		return value
	case <-time.After(Bound):
		t.Fatalf("%s never happened", event)
		panic("unreachable")
	}
}

// Send puts [value] on [channel] and fails the test naming [event] if nobody takes it.
func Send[T any](t testing.TB, channel chan<- T, value T, event string) {
	t.Helper()
	select {
	case channel <- value:
	case <-time.After(Bound):
		t.Fatalf("%s never happened", event)
	}
}

// Wait returns once [group] is done and fails the test naming [event] if it never is.
func Wait(t testing.TB, group *sync.WaitGroup, event string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		group.Wait()
		close(done)
	}()
	Receive(t, done, event)
}
