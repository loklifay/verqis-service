package tunnel

import (
	"testing"
	"time"

	"verqis-service/internal/route"
)

func TestAnAskInMinutesNobodyWatchedStartsTheGraceOver(t *testing.T) {
	var peer liveness
	start := time.Now()
	peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 500}, start)

	woke := start.Add(5 * time.Minute)
	for second := range 91 {
		if peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 560 + uint64(second)}, woke.Add(time.Duration(second)*time.Second)) {
			t.Fatalf("gave up %d s after the watch came back", second)
		}
	}
	if !peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 700}, woke.Add(92*time.Second)) {
		t.Error("a whole silent grace after the gap still reads as a live tunnel")
	}
}

func TestAnIdleTunnelIsNotADeadOne(t *testing.T) {
	var peer liveness
	start := time.Now()

	for minute := range 10 {
		counters := route.Counters{ReceivedBytes: 100, SentBytes: 200}
		if peer.gone(counters, start.Add(time.Duration(minute)*time.Minute)) {
			t.Fatalf("called the peer gone after %d minutes of silence on both sides", minute)
		}
	}
}

func TestATunnelThatKeepsAnsweringIsAlive(t *testing.T) {
	var peer liveness
	start := time.Now()

	for minute := range 10 {
		counters := route.Counters{
			ReceivedBytes: uint64(minute) * 1000,
			SentBytes:     uint64(minute) * 500,
		}
		if peer.gone(counters, start.Add(time.Duration(minute)*time.Minute)) {
			t.Fatalf("called the peer gone while it was answering, minute %d", minute)
		}
	}
}

func TestTrafficWithNothingComingBackIsAPeerThatWent(t *testing.T) {
	var peer liveness
	start := time.Now()

	peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 500}, start)

	// Still inside the grace: a stall of a few seconds is not a server gone.
	if peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 900}, start.Add(30*time.Second)) {
		t.Fatal("gave up inside the grace")
	}
	if !peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 1300}, start.Add(2*time.Minute)) {
		t.Fatal("kept calling the tunnel connected with nothing coming back")
	}
}

// Polled every second, as the controllers do: applications behind a dead tunnel
// retry with pauses, and a second with nothing sent is no answer.
func TestRetriesWithPausesStillReadAsAPeerThatWent(t *testing.T) {
	var peer liveness
	start := time.Now()
	sent := uint64(500)

	gone := false
	for second := 0; second <= 120 && !gone; second++ {
		if second%7 == 0 {
			sent += 60
		}
		gone = peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: sent},
			start.Add(time.Duration(second)*time.Second))
		if gone && second <= 90 {
			t.Fatalf("gave up at %d s, inside the grace", second)
		}
	}
	if !gone {
		t.Fatal("two minutes of unanswered retries still read as a live tunnel")
	}
}

func TestOneAnswerRestartsTheWindow(t *testing.T) {
	var peer liveness
	start := time.Now()

	peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 500}, start)
	peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 900}, start.Add(80*time.Second))
	peer.gone(route.Counters{ReceivedBytes: 1200, SentBytes: 1000}, start.Add(85*time.Second))

	if peer.gone(route.Counters{ReceivedBytes: 1200, SentBytes: 1400}, start.Add(2*time.Minute)) {
		t.Fatal("counted from before the answer that arrived")
	}
}

func TestAProxySessionIsSilentOnlyWhenNothingAnswersAtAll(t *testing.T) {
	start := time.Now()
	writing := func(at int) Statistics {
		return Statistics{ReceivedBytes: 100, SentBytes: uint64(200 + at)}
	}

	t.Run("nothing comes back and there is no engine to ask", func(t *testing.T) {
		var peer liveness
		var silent bool
		for minute := range 4 {
			silent = silentSession(
				&peer, nil, writing(minute), start.Add(time.Duration(minute)*time.Minute))
		}
		if !silent {
			t.Error("a port that wrote for four minutes and heard nothing reads as alive")
		}
	})

	t.Run("an answer of its own keeps the session alive", func(t *testing.T) {
		var peer liveness
		var silent bool
		for minute := range 4 {
			at := start.Add(time.Duration(minute) * time.Minute)
			counted := Statistics{
				ReceivedBytes: uint64(100 + minute),
				SentBytes:     uint64(200 + minute),
			}
			silent = silentSession(&peer, nil, counted, at)
		}
		if silent {
			t.Error("a port that is being answered reads as silent")
		}
	})

	t.Run("an idle port is not a dead one", func(t *testing.T) {
		var peer liveness
		var silent bool
		for minute := range 4 {
			counted := Statistics{ReceivedBytes: 100, SentBytes: 200}
			silent = silentSession(
				&peer, nil, counted, start.Add(time.Duration(minute)*time.Minute))
		}
		if silent {
			t.Error("a port nobody is using reads as a peer that went away")
		}
	})
}

// Polled every second, as the controllers do: the applications keep asking and
// the server answers once every period.
func scraps(supply *starvation, start time.Time, from, to, period int, sent, received *uint64) bool {
	starved := false
	for second := from; second < to; second++ {
		*sent += 400
		if second%period == 0 {
			*received += 1500
		}
		starved = supply.starved(route.Counters{ReceivedBytes: *received, SentBytes: *sent},
			start.Add(time.Duration(second)*time.Second))
	}
	return starved
}

func TestAServerAnsweringInScrapsIsStarved(t *testing.T) {
	var supply starvation
	start := time.Now()
	var sent, received uint64

	if scraps(&supply, start, 0, 170, 20, &sent, &received) {
		t.Fatal("judged before a whole window was seen")
	}
	if !scraps(&supply, start, 170, 200, 20, &sent, &received) {
		t.Fatal("a server answering once in twenty seconds still carries the session")
	}
}

// A long upload reads as owed. A probe the server answered pays it off, and the
// grace runs again from there.
func TestAPeerAnsweringAProbeIsOwedNothing(t *testing.T) {
	var peer liveness
	start := time.Now()
	uploading := func(from, to time.Duration) (gone bool) {
		for at := from; at <= to; at += 30 * time.Second {
			gone = peer.gone(route.Counters{ReceivedBytes: 1000, SentBytes: 500 + uint64(at/time.Second)}, start.Add(at))
		}
		return gone
	}
	if !uploading(0, 2*time.Minute) {
		t.Fatal("the upload never read as owed")
	}

	peer.answered()

	if uploading(150*time.Second, 3*time.Minute) {
		t.Fatal("still gone right after the server answered")
	}
	if !uploading(210*time.Second, 5*time.Minute) {
		t.Fatal("an answer excused the quiet after it too")
	}
}

func TestAProbeAnsweredStartsTheStarvedWindowOver(t *testing.T) {
	var supply starvation
	start := time.Now()
	var sent, received uint64
	if !scraps(&supply, start, 0, 200, 20, &sent, &received) {
		t.Fatal("the scraps never read as starved")
	}

	supply.answered(start.Add(200 * time.Second))

	if scraps(&supply, start, 200, 370, 20, &sent, &received) {
		t.Fatal("judged again before a whole window after the answer")
	}
	if !scraps(&supply, start, 370, 400, 20, &sent, &received) {
		t.Fatal("an answer excused the scraps after it too")
	}
}

func TestAServerAnsweringEverySecondIsNotStarved(t *testing.T) {
	var supply starvation
	start := time.Now()
	var sent, received uint64

	if scraps(&supply, start, 0, 600, 1, &sent, &received) {
		t.Error("a server answering every ask reads as starving the session")
	}
}

func TestAnIdleTunnelIsNotStarved(t *testing.T) {
	var supply starvation
	start := time.Now()

	starved := false
	for second := range 600 {
		starved = supply.starved(route.Counters{ReceivedBytes: 100, SentBytes: 200},
			start.Add(time.Duration(second)*time.Second))
	}
	if starved {
		t.Error("a tunnel nobody uses reads as starved")
	}
}

func TestALongPollUnderTheVolumeIsNotStarved(t *testing.T) {
	var supply starvation
	start := time.Now()
	var sent, received uint64

	starved := false
	for second := range 600 {
		switch second % 30 {
		case 0:
			sent += 1000
		case 29:
			received += 2000
		}
		starved = supply.starved(route.Counters{ReceivedBytes: received, SentBytes: sent},
			start.Add(time.Duration(second)*time.Second))
	}
	if starved {
		t.Error("a request waiting half a minute for its push reads as a starving server")
	}
}

func TestStarvationNeedsAWholeGoodWindowToEnd(t *testing.T) {
	var supply starvation
	start := time.Now()
	var sent, received uint64

	scraps(&supply, start, 0, 200, 20, &sent, &received)
	if !scraps(&supply, start, 200, 260, 1, &sent, &received) {
		t.Fatal("a minute of answers undid three minutes of scraps")
	}
	if scraps(&supply, start, 260, 400, 1, &sent, &received) {
		t.Error("still starved after a whole window of answers")
	}
}

func TestMinutesNobodyWatchedStartTheStarvedWindowOver(t *testing.T) {
	var supply starvation
	start := time.Now()
	counters := func(sent uint64) route.Counters { return route.Counters{ReceivedBytes: 100, SentBytes: sent} }

	supply.starved(counters(0), start)
	supply.starved(counters(0), start.Add(300*time.Second))
	starved := false
	for second := 305; second < 480; second += 5 {
		starved = starved || supply.starved(counters(16*1024), start.Add(time.Duration(second)*time.Second))
	}
	if starved {
		t.Fatal("judged before a whole window after the gap was seen")
	}
	if !supply.starved(counters(16*1024), start.Add(480*time.Second)) {
		t.Error("a whole silent window after the gap still carries the session")
	}
}

func TestCountersThatStartOverKeepTheWindow(t *testing.T) {
	var supply starvation
	start := time.Now()
	var sent, received uint64

	scraps(&supply, start, 0, 200, 20, &sent, &received)
	sent, received = 0, 0
	if !scraps(&supply, start, 200, 205, 20, &sent, &received) {
		t.Error("counters starting over cleared what the minutes before them showed")
	}
}
