package tunnel

import (
	"testing"
	"time"
)

// The engine is polled every second and repeats its latest handshake between
// two of them.
func TestAHandshakeReadOnEveryPollCountsOnce(t *testing.T) {
	var history HandshakeHistory
	at := time.Now()

	for range 5 {
		history.note(at)
	}

	if history.Count != 1 || history.Widest != 0 {
		t.Errorf("one handshake read five times is %+v", history)
	}
}

func TestTheWidestWaitBetweenHandshakesIsKept(t *testing.T) {
	var history HandshakeHistory
	start := time.Now()

	for _, after := range []time.Duration{0, 100 * time.Second, 230 * time.Second, 330 * time.Second} {
		history.note(start.Add(after))
	}

	if history.Count != 4 {
		t.Errorf("counted %d handshakes", history.Count)
	}
	if history.Widest != 130*time.Second {
		t.Errorf("the widest wait is %v", history.Widest)
	}
}

// Before the first handshake the engine reports none.
func TestNoHandshakeIsNotOne(t *testing.T) {
	var history HandshakeHistory

	history.note(time.Time{})

	if history.Count != 0 || !history.Last.IsZero() {
		t.Errorf("nothing counted as %+v", history)
	}
}
