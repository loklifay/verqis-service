package tunnel

import (
	"testing"
	"time"
)

func TestTheFirstReadingIsNoResume(t *testing.T) {
	var clock wallClock

	if _, jumped := clock.read(time.Now()); jumped {
		t.Error("read a resume off the first reading, with nothing before it")
	}
}

func TestReadingsOnTimeAreNoResume(t *testing.T) {
	var clock wallClock
	now := time.Now()
	clock.read(now)

	for range 4 {
		now = now.Add(wallClockInterval + time.Second)
		if _, jumped := clock.read(now); jumped {
			t.Fatal("read a resume off a reading that came on time")
		}
	}
}

func TestAReadingLongPastTheIntervalIsAResume(t *testing.T) {
	var clock wallClock
	now := time.Now()
	clock.read(now)

	gap, jumped := clock.read(now.Add(40 * time.Minute))

	if !jumped {
		t.Fatal("slept forty minutes and read no resume")
	}
	if gap != 40*time.Minute {
		t.Errorf("read a jump of %v, want 40m", gap)
	}
	if _, jumped := clock.read(now.Add(40*time.Minute + wallClockInterval)); jumped {
		t.Error("read the same resume twice")
	}
}

func TestAClockSetBackIsNoResume(t *testing.T) {
	var clock wallClock
	now := time.Now()
	clock.read(now)

	if _, jumped := clock.read(now.Add(-time.Hour)); jumped {
		t.Error("read a resume off a clock set back")
	}
}

// The power event arrives on waking, the clock reading up to an interval later.
func TestTheClockDoesNotRepeatAResumeAlreadyReported(t *testing.T) {
	var clock wallClock
	now := time.Now()
	clock.read(now)

	woke := now.Add(time.Hour)
	if !clock.resumed(woke) {
		t.Fatal("took the first report of a wake-up for a repeat")
	}
	if _, jumped := clock.read(woke.Add(wallClockInterval / 2)); jumped {
		t.Error("the clock reported the wake-up the service manager already had")
	}
}

func TestAReportAfterTheClockIsARepeat(t *testing.T) {
	var clock wallClock
	now := time.Now()
	clock.read(now)
	clock.read(now.Add(time.Hour))

	if clock.resumed(now.Add(time.Hour + 3*time.Second)) {
		t.Error("took the service manager's report of a wake-up the clock had read for news")
	}
}

func TestAReportLongAfterTheClockIsNews(t *testing.T) {
	var clock wallClock
	now := time.Now()
	clock.read(now)
	clock.read(now.Add(time.Hour))

	if !clock.resumed(now.Add(2 * time.Hour)) {
		t.Error("took a second wake-up an hour later for a repeat of the first")
	}
}
