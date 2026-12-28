package apptraffic

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fakeTrace struct {
	attempts int
	starts   int
	stops    int
	add      func(id uint32, at time.Time, moved Usage)
	ended    func(error)
	fail     error

	// Nil leaves the source without a count of what it dropped.
	losses  func() (Losses, error)
	partial error
}

func (f *fakeTrace) start(counter *Counter, ended func(error)) (source, error) {
	f.attempts++
	if f.fail != nil {
		return source{}, f.fail
	}
	f.starts++
	f.add, f.ended = counter.Add, ended
	return source{stop: func() { f.stops++ }, losses: f.losses, partial: f.partial}, nil
}

type clock struct{ at time.Time }

func (c *clock) now() time.Time { return c.at }

func newTestMonitor(trace *fakeTrace, clock *clock) *Monitor {
	host := &machine{processes: map[uint32]*fakeProcess{1: {path: `C:\Apps\app.exe`, started: time.Unix(1000, 0)}}}
	monitor := newMonitor(trace.start, host.open, hideService)
	monitor.idle = time.Hour
	monitor.now = clock.now
	monitor.log = func(string, ...any) {}
	return monitor
}

func TestTheFirstReadStartsTheTraceAndLaterOnesReuseIt(t *testing.T) {
	trace := &fakeTrace{}
	clock := &clock{at: time.Unix(1000, 0)}
	monitor := newTestMonitor(trace, clock)
	defer monitor.Close()

	first, err := monitor.Read()
	if err != nil {
		t.Fatal(err)
	}
	trace.add(1, time.Time{}, Usage{Received: 64})
	clock.at = clock.at.Add(time.Second)
	second, err := monitor.Read()
	if err != nil {
		t.Fatal(err)
	}

	if trace.starts != 1 {
		t.Fatalf("started %d times, want 1", trace.starts)
	}
	if !second.Since.Equal(first.Since) {
		t.Fatalf("since moved from %v to %v", first.Since, second.Since)
	}
	if !second.Taken.Equal(clock.at) || !first.Taken.Equal(clock.at.Add(-time.Second)) {
		t.Fatalf("taken at %v and %v, want each read's own moment", first.Taken, second.Taken)
	}
	if len(second.Programs) != 1 || second.Programs[0].Received != 64 {
		t.Fatalf("got %+v", second.Programs)
	}
}

func TestATraceNobodyAsksAboutStopsAndTheNextReadStartsOver(t *testing.T) {
	trace := &fakeTrace{}
	clock := &clock{at: time.Unix(1000, 0)}
	monitor := newTestMonitor(trace, clock)
	defer monitor.Close()

	first, _ := monitor.Read()
	trace.add(1, time.Time{}, Usage{Received: 64})

	clock.at = clock.at.Add(30 * time.Minute)
	monitor.expire()
	if trace.stops != 0 {
		t.Fatal("stopped while still within the idle time")
	}

	clock.at = clock.at.Add(time.Hour)
	monitor.expire()
	if trace.stops != 1 {
		t.Fatalf("stopped %d times, want 1", trace.stops)
	}

	again, _ := monitor.Read()
	if trace.starts != 2 || again.Since.Equal(first.Since) {
		t.Fatalf("starts %d, since %v after %v", trace.starts, again.Since, first.Since)
	}
	if len(again.Programs) != 0 {
		t.Fatalf("the new count carried %+v", again.Programs)
	}
}

// Asked every second, a start that keeps failing would be tried and written
// down every second.
func TestAFailedStartIsTriedAgainAfterThePauseAndSaidOnce(t *testing.T) {
	trace := &fakeTrace{fail: errors.New("access denied")}
	clock := &clock{at: time.Unix(1000, 0)}
	monitor := newTestMonitor(trace, clock)
	log := &lines{}
	monitor.log = log.log
	defer monitor.Close()

	for range 10 {
		if _, err := monitor.Read(); err == nil || !strings.Contains(err.Error(), "access denied") {
			t.Fatalf("got %v, want the failure of the start", err)
		}
		clock.at = clock.at.Add(restartAfter / 10)
	}
	if trace.attempts != 1 || len(log.said) != 1 || !strings.Contains(log.said[0], "access denied") {
		t.Fatalf("tried %d times and said %q within the pause, want once", trace.attempts, log.said)
	}

	trace.fail = nil
	reading, err := monitor.Read()
	if err != nil {
		t.Fatal(err)
	}
	if trace.attempts != 2 || trace.starts != 1 || !reading.Since.Equal(clock.at) {
		t.Fatalf("tried %d times, started %d, since %v at %v", trace.attempts, trace.starts, reading.Since, clock.at)
	}
}

// The service stops while a connection it accepted still asks. Another trace
// would outlive the process.
func TestAClosedMonitorStartsNoTrace(t *testing.T) {
	trace := &fakeTrace{}
	monitor := newTestMonitor(trace, &clock{at: time.Unix(1000, 0)})

	if _, err := monitor.Read(); err != nil {
		t.Fatal(err)
	}
	monitor.Close()

	if _, err := monitor.Read(); !errors.Is(err, ErrClosed) {
		t.Fatalf("a read after the close got %v, want ErrClosed", err)
	}
	if trace.starts != 1 || trace.stops != 1 {
		t.Fatalf("started %d and stopped %d times, want 1 and 1", trace.starts, trace.stops)
	}
}

func TestAClosedMonitorLeavesNoTimerRunning(t *testing.T) {
	monitor := newTestMonitor(&fakeTrace{}, &clock{at: time.Unix(1000, 0)})
	if _, err := monitor.Read(); err != nil {
		t.Fatal(err)
	}

	monitor.Close()

	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	if monitor.timer.Stop() {
		t.Error("the idle timer was still running after the close")
	}
}

// A source stopped from outside leaves a count that never grows again. Asked
// every second, the monitor would otherwise answer it as live forever.
func TestATraceThatEndedByItselfIsNotAnsweredAsLive(t *testing.T) {
	trace := &fakeTrace{}
	clock := &clock{at: time.Unix(1000, 0)}
	monitor := newTestMonitor(trace, clock)
	defer monitor.Close()

	first, _ := monitor.Read()
	trace.add(1, time.Time{}, Usage{Received: 64})
	lost := errors.New("the session was stopped")
	ended := trace.ended
	ended(lost)

	if trace.stops != 1 {
		t.Fatalf("stopped %d times, want 1", trace.stops)
	}
	clock.at = clock.at.Add(time.Second)
	if _, err := monitor.Read(); !errors.Is(err, lost) {
		t.Fatalf("got %v right after the end, want %v", err, lost)
	}
	if trace.starts != 1 {
		t.Fatalf("started again %d times within the pause", trace.starts-1)
	}

	clock.at = clock.at.Add(restartAfter)
	again, err := monitor.Read()
	if err != nil {
		t.Fatal(err)
	}
	if trace.starts != 2 || again.Since.Equal(first.Since) || len(again.Programs) != 0 {
		t.Fatalf("starts %d, since %v after %v, programs %+v", trace.starts, again.Since, first.Since, again.Programs)
	}

	ended(lost)
	if trace.stops != 1 {
		t.Error("the end of the old trace stopped the new one")
	}
}

func TestWithoutATraceTheMonitorIsUnsupported(t *testing.T) {
	monitor := newMonitor(nil, nil, hideService)
	if _, err := monitor.Read(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
}

type lines struct{ said []string }

func (l *lines) log(format string, args ...any) {
	l.said = append(l.said, fmt.Sprintf(format, args...))
}

// Losses are written down as they grow, at most once a minute for a source that
// keeps dropping, and a new trace counts its own from nothing.
func TestTheLossesOfATraceAreSaidAsTheyGrow(t *testing.T) {
	losses := Losses{}
	trace := &fakeTrace{losses: func() (Losses, error) { return losses, nil }}
	clock := &clock{at: time.Unix(1000, 0)}
	monitor := newTestMonitor(trace, clock)
	log := &lines{}
	monitor.log = log.log
	defer monitor.Close()

	read := func() {
		t.Helper()
		if _, err := monitor.Read(); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if len(log.said) != 0 {
		t.Fatalf("a trace that lost nothing said %q", log.said)
	}

	losses = Losses{Events: 12, Buffers: 1}
	read()
	if len(log.said) != 1 || !strings.Contains(log.said[0], "12 events and 1 buffers") {
		t.Fatalf("said %q", log.said)
	}

	losses.Events = 40
	clock.at = clock.at.Add(time.Second)
	read()
	if len(log.said) != 1 {
		t.Fatalf("a second line within the minute: %q", log.said)
	}
	clock.at = clock.at.Add(lossesSaidEvery)
	read()
	if len(log.said) != 2 || !strings.Contains(log.said[1], "40 events") {
		t.Fatalf("said %q", log.said)
	}
	clock.at = clock.at.Add(lossesSaidEvery)
	read()
	if len(log.said) != 2 {
		t.Fatalf("losses that did not grow were said again: %q", log.said)
	}

	trace.ended(errors.New("the session was stopped"))
	clock.at = clock.at.Add(restartAfter)
	losses = Losses{Events: 3}
	read()
	if len(log.said) != 4 || !strings.Contains(log.said[3], "3 events") {
		t.Fatalf("the new trace's losses were measured against the old one's: %q", log.said)
	}
}

// Bytes no process could be told for are said even by a source that counts no
// drops of its own.
func TestBytesThatWentToNoProcessAreSaidAsALoss(t *testing.T) {
	trace := &fakeTrace{}
	clock := &clock{at: time.Unix(1000, 0)}
	monitor := newTestMonitor(trace, clock)
	log := &lines{}
	monitor.log = log.log
	defer monitor.Close()

	if _, err := monitor.Read(); err != nil {
		t.Fatal(err)
	}
	trace.add(1, time.Unix(999, 0), Usage{Received: 64})
	if _, err := monitor.Read(); err != nil {
		t.Fatal(err)
	}
	if len(log.said) != 1 || !strings.Contains(log.said[0], "64 bytes went to no process") {
		t.Fatalf("said %q", log.said)
	}
}

func TestLossesThatCannotBeReadAreSaidOnce(t *testing.T) {
	trace := &fakeTrace{losses: func() (Losses, error) { return Losses{}, errors.New("access denied") }}
	monitor := newTestMonitor(trace, &clock{at: time.Unix(1000, 0)})
	log := &lines{}
	monitor.log = log.log
	defer monitor.Close()

	for range 3 {
		if _, err := monitor.Read(); err != nil {
			t.Fatal(err)
		}
	}
	if len(log.said) != 1 || !strings.Contains(log.said[0], "access denied") {
		t.Fatalf("said %q", log.said)
	}
}

// A trace that could not tell of processes still counts, and says once why
// short-lived programs will be missing.
func TestATraceWithoutProcessEventsIsSaidOnceAndStillCounts(t *testing.T) {
	trace := &fakeTrace{partial: errors.New("process starts are not traced: access denied")}
	clock := &clock{at: time.Unix(1000, 0)}
	monitor := newTestMonitor(trace, clock)
	log := &lines{}
	monitor.log = log.log
	defer monitor.Close()

	if _, err := monitor.Read(); err != nil {
		t.Fatal(err)
	}
	trace.add(1, time.Unix(1001, 0), Usage{Sent: 64})
	reading, err := monitor.Read()
	if err != nil {
		t.Fatal(err)
	}
	if len(log.said) != 1 || !strings.Contains(log.said[0], "process starts are not traced") {
		t.Fatalf("said %q", log.said)
	}
	if len(reading.Programs) != 1 || reading.Programs[0].Sent != 64 {
		t.Fatalf("got %+v", reading.Programs)
	}
}
