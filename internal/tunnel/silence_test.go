package tunnel

import (
	"testing"
	"time"
)

func TestASessionQuietAgainAfterItsRestartIsUnanswered(t *testing.T) {
	var silence silenceAfterRestart
	silence.noted(StateReconnecting)
	if silence.unanswered {
		t.Fatal("unanswered before the service tried anything")
	}

	silence.restarted()
	silence.noted(StateConnecting)
	silence.noted(StateConnected)
	if silence.unanswered {
		t.Fatal("unanswered on the first connected, which an XRay session reads before any answer")
	}
	if !silence.noted(StateReconnecting) || !silence.unanswered {
		t.Fatal("quiet again after the restart, want unanswered")
	}

	if !silence.noted(StateConnected) || silence.unanswered {
		t.Fatal("an answer after the silence, want it cleared")
	}
	if silence.noted(StateReconnecting) {
		t.Error("quiet with no restart since the answer, want nothing said")
	}
}

// quietAfterSamples raises a session again for its silence, has it sampled every [step] for
// [lasting] with what [sample] makes of each moment, and answers whether the next silence is
// taken for the one before.
func quietAfterSamples(step, lasting time.Duration, sample func(at time.Duration) Statistics) bool {
	var silence silenceAfterRestart
	silence.noted(StateReconnecting)
	silence.restarted()
	silence.noted(StateConnecting)
	silence.noted(StateConnected)
	raised := time.Unix(1000, 0)
	for at := time.Duration(0); at <= lasting; at += step {
		statistics := sample(at)
		statistics.Sampled = raised.Add(at)
		silence.heard(statistics)
	}
	silence.noted(StateReconnecting)
	return silence.unanswered
}

func TestOnlySteadyAnswersAfterTheRestartMakeTheNextSilenceItsOwn(t *testing.T) {
	received := func(every time.Duration) func(time.Duration) Statistics {
		return func(at time.Duration) Statistics { return Statistics{ReceivedBytes: uint64(at / every)} }
	}
	for _, c := range []struct {
		name       string
		lasting    time.Duration
		sample     func(time.Duration) Statistics
		unanswered bool
	}{
		{"a steady flow", 10 * time.Minute, received(time.Second), false},
		{"a flow cut short", 2 * time.Minute, received(time.Second), true},
		{"no answer at all", time.Hour, func(time.Duration) Statistics { return Statistics{ReceivedBytes: 512} }, true},
		{"a byte now and then", time.Hour, received(10 * time.Minute), true},
		{"counters that start over once", time.Hour, func(at time.Duration) Statistics {
			if at < time.Minute {
				return Statistics{ReceivedBytes: 512}
			}
			return Statistics{}
		}, true},
		{"an idle session that shakes hands", time.Hour, func(at time.Duration) Statistics {
			return Statistics{LastHandshake: time.Unix(1000, 0).Add(at.Truncate(2 * time.Minute))}
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := quietAfterSamples(time.Second, c.lasting, c.sample); got != c.unanswered {
				t.Errorf("unanswered %v at the next silence, want %v", got, c.unanswered)
			}
		})
	}
}

func TestASilenceInTheMiddleStartsTheAnswersOver(t *testing.T) {
	silence := silenceAfterRestart{awaiting: true}
	raised := time.Unix(1000, 0)
	for at := time.Duration(0); at < steadyAnswers; at += time.Second {
		silence.heard(Statistics{ReceivedBytes: uint64(at), Sampled: raised.Add(at)})
	}
	silence.noted(StateConnecting)
	silence.noted(StateConnected)
	silence.heard(Statistics{ReceivedBytes: 1, Sampled: raised.Add(steadyAnswers)})
	silence.heard(Statistics{ReceivedBytes: 2, Sampled: raised.Add(steadyAnswers + time.Second)})

	if !silence.awaiting {
		t.Error("the answers of the session before were counted for the one after")
	}
}

func TestOnlyALiveSessionIsReportedUnanswered(t *testing.T) {
	manager, _ := managerWithOwnStores(t)
	backend := &standing{state: StateReconnecting}
	manager.active = backend
	manager.silence = silenceAfterRestart{awaiting: true, unanswered: true}

	if !manager.Snapshot().Unanswered {
		t.Error("a quiet session after its restart was not reported")
	}
	backend.set(StateDisconnected)
	if manager.Snapshot().Unanswered {
		t.Error("a disconnected tunnel was reported unanswered")
	}

	backend.set(StateReconnecting)
	manager.Stop(false)
	if manager.silence.unanswered {
		t.Error("a stop kept the silence for the next session")
	}
}

func TestASilenceAcrossAWakeIsForgotten(t *testing.T) {
	manager, tunnel := managerUnderTunnel(t, trustedNetwork)
	tunnel.roaming = true
	manager.silence = silenceAfterRestart{awaiting: true, unanswered: true}

	manager.clockJumped(time.Hour)
	manager.onNetworkSettled()

	if manager.silence != (silenceAfterRestart{}) {
		t.Errorf("the silence before the sleep was kept: %+v", manager.silence)
	}
}

func TestASilenceOntoAnotherNetworkIsForgotten(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	manager.startUnattended = func([]byte, startOrigin, int) error { return nil }
	manager.silence = silenceAfterRestart{awaiting: true}

	standIn(manager, otherNetwork)
	manager.onNetworkSettled()

	if manager.silence != (silenceAfterRestart{}) {
		t.Errorf("the silence on the network left was kept: %+v", manager.silence)
	}
}

func TestASilenceOnTheSameNetworkStays(t *testing.T) {
	manager, _ := managerUnderTunnel(t, trustedNetwork)
	manager.silence = silenceAfterRestart{awaiting: true}

	manager.onNetworkSettled()

	if !manager.silence.awaiting {
		t.Error("a lease renewal forgot the restart the session is quiet after")
	}
}
