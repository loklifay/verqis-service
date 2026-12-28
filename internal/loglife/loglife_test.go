package loglife

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/jsonstore"
)

type written struct {
	stamp time.Time
	line  string
}

// memory stands for the ring, stamped by the same clock as the [Keeper], and is
// locked like it: the timer of the keeper reads what the test writes.
type memory struct {
	mutex   sync.Mutex
	now     func() time.Time
	lines   []written
	refusal error
	wipes   int
}

func (m *memory) write(line string) { m.writeAt(m.now(), line) }

func (m *memory) writeAt(stamp time.Time, line string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.lines = append(m.lines, written{stamp, line})
}

func (m *memory) refuse(refusal error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.refusal = refusal
}

func (m *memory) Expire(until time.Time) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.wipes++
	if m.refusal != nil {
		return m.refusal
	}
	m.lines = slices.DeleteFunc(m.lines, func(line written) bool { return !line.stamp.After(until) })
	return nil
}

func (m *memory) LinesAfter(moment time.Time) []string {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	var lines []string
	for _, line := range m.lines {
		if line.stamp.After(moment) {
			lines = append(lines, line.line)
		}
	}
	return lines
}

func (m *memory) holds() []string { return m.LinesAfter(time.Time{}) }

// run gives [body] a service with a log in a bubble of fake time. A [Keeper] left
// with a deadline would keep its timer going past the bubble.
func run(t *testing.T, body func(t *testing.T, path string, log *memory, start func() *Keeper)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log-until.json")
	synctest.Test(t, func(t *testing.T) {
		log := &memory{now: time.Now}
		var started []*Keeper
		body(t, path, log, func() *Keeper {
			for _, earlier := range started {
				stop(earlier)
			}
			keeper := &Keeper{store: log, now: log.now}
			started = append(started, keeper)
			keeper.Load(path)
			return keeper
		})
		for _, keeper := range started {
			stop(keeper)
		}
	})
}

// stop is the process ending: its timers die with it.
func stop(keeper *Keeper) {
	keeper.mutex.Lock()
	defer keeper.mutex.Unlock()
	if keeper.timer != nil {
		keeper.timer.Stop()
	}
}

func in(wait time.Duration) int64 { return time.Now().Add(wait).UnixMilli() }

func expect(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func TestTheLogIsWipedAtItsDeadlineWithNobodyAsking(t *testing.T) {
	run(t, func(t *testing.T, _ string, log *memory, start func() *Keeper) {
		keeper := start()
		log.write("old")
		keeper.Set(in(time.Hour))

		time.Sleep(time.Hour - time.Second)
		synctest.Wait()
		expect(t, "before the deadline", log.holds(), "old")

		time.Sleep(time.Second)
		synctest.Wait()
		expect(t, "at the deadline", log.holds())

		time.Sleep(time.Second)
		log.write("new")
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		expect(t, "a day after", keeper.Lines(), "new")
	})
}

func TestTheNewestDeadlineStands(t *testing.T) {
	for name, next := range map[string]struct {
		wait  time.Duration
		gone  time.Duration
		never bool
	}{
		"prolonged":    {wait: 3 * time.Hour, gone: 3 * time.Hour},
		"shortened":    {wait: time.Minute, gone: time.Minute},
		"past already": {wait: -time.Minute, gone: 0},
		"no end":       {never: true},
	} {
		t.Run(name, func(t *testing.T) {
			run(t, func(t *testing.T, _ string, log *memory, start func() *Keeper) {
				keeper := start()
				keeper.Set(in(time.Hour))
				log.writeAt(time.Now().Add(-time.Hour), "old")
				if next.never {
					keeper.Set(0)
					time.Sleep(1000 * time.Hour)
					synctest.Wait()
					expect(t, "with no deadline", keeper.Lines(), "old")
					return
				}

				keeper.Set(in(next.wait))

				if next.gone > 0 {
					time.Sleep(next.gone - time.Second)
					synctest.Wait()
					expect(t, "before the newest deadline", log.holds(), "old")
					time.Sleep(time.Second)
				}
				synctest.Wait()
				expect(t, "at the newest deadline", log.holds())
			})
		})
	}
}

func TestADeadlineOutlivesTheProcess(t *testing.T) {
	run(t, func(t *testing.T, _ string, log *memory, start func() *Keeper) {
		start().Set(in(time.Hour))
		log.write("old")

		start()
		time.Sleep(time.Hour)
		synctest.Wait()

		expect(t, "after a restart", log.holds())
	})
}

func TestADeadlineMetWhileTheServiceWasDownIsMetAtItsStart(t *testing.T) {
	run(t, func(t *testing.T, _ string, log *memory, start func() *Keeper) {
		keeper := start()
		keeper.Set(in(time.Hour))
		log.write("old")
		stop(keeper)
		time.Sleep(2 * time.Hour)
		log.write("starting")

		start()

		expect(t, "at the start", log.holds(), "starting")
	})
}

func TestADeadlineSpentIsNotSpentAgainAfterARestart(t *testing.T) {
	run(t, func(t *testing.T, path string, log *memory, start func() *Keeper) {
		start().Set(in(time.Hour))
		time.Sleep(time.Hour)
		synctest.Wait()

		start()

		if log.wipes != 1 {
			t.Errorf("wiped %d times", log.wipes)
		}
		if kept := jsonstore.Load[record](path); kept != (record{}) {
			t.Errorf("the document keeps %+v", kept)
		}
	})
}

// A sleep moves the wall clock and leaves the timer where it was.
func TestADeadlinePassedInASleepIsMetOnTheWakeAndOnARead(t *testing.T) {
	for name, met := range map[string]func(*Keeper){
		"wake": (*Keeper).Check,
		"read": func(keeper *Keeper) { keeper.Lines() },
		"off":  func(keeper *Keeper) { keeper.Set(0) },
		"none of them": func(*Keeper) {
			time.Sleep(checkEvery)
			synctest.Wait()
		},
	} {
		t.Run(name, func(t *testing.T) {
			run(t, func(t *testing.T, _ string, log *memory, start func() *Keeper) {
				var slept atomic.Int64
				log.now = func() time.Time { return time.Now().Add(time.Duration(slept.Load())) }
				keeper := start()
				keeper.Set(in(time.Hour))
				log.write("old")
				slept.Store(int64(8 * time.Hour))

				met(keeper)

				expect(t, "after the sleep", log.holds())
			})
		})
	}
}

func TestAStoreThatWouldNotBeWipedIsHiddenAndWipedLater(t *testing.T) {
	run(t, func(t *testing.T, _ string, log *memory, start func() *Keeper) {
		keeper := start()
		keeper.Set(in(time.Hour))
		log.write("old")
		log.refuse(errors.New("busy"))
		time.Sleep(time.Hour)
		synctest.Wait()

		expect(t, "while refused", keeper.Lines())
		keeper.Lines()
		if log.wipes != 1 {
			t.Errorf("a read tried the wipe again, %d in all", log.wipes)
		}

		log.refuse(nil)
		time.Sleep(checkEvery)
		synctest.Wait()
		expect(t, "once it can", log.holds())
	})
}

func TestAWipeStillOwedOutlivesTheNextDeadline(t *testing.T) {
	for name, c := range map[string]struct {
		next     time.Duration
		restarts bool
	}{
		"no deadline":                 {},
		"a later one":                 {next: 24 * time.Hour},
		"no deadline and a restart":   {restarts: true},
		"a later one and a restart":   {next: 24 * time.Hour, restarts: true},
		"one sooner than the retry":   {next: time.Second},
		"a deadline past already too": {next: -time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			run(t, func(t *testing.T, _ string, log *memory, start func() *Keeper) {
				keeper := start()
				keeper.Set(in(time.Hour))
				log.write("old")
				log.refuse(errors.New("busy"))
				time.Sleep(time.Hour)
				synctest.Wait()

				if c.next == 0 {
					keeper.Set(0)
				} else {
					keeper.Set(in(c.next))
				}
				time.Sleep(2 * time.Second)
				log.write("new")
				expect(t, "under the next deadline", keeper.Lines(), "new")
				if c.restarts {
					keeper = start()
					expect(t, "after a restart", keeper.Lines(), "new")
				}

				log.refuse(nil)
				time.Sleep(checkEvery)
				synctest.Wait()
				expect(t, "once it can", log.holds(), "new")
				wipes := log.wipes
				time.Sleep(time.Hour)
				synctest.Wait()
				if log.wipes != wipes {
					t.Errorf("a wipe done was done again, %d times", log.wipes-wipes)
				}
			})
		})
	}
}

func TestADeadlineThatWouldNotReadHidesTheLogUntilItDoes(t *testing.T) {
	for name, stated := range map[string]bool{"read later": false, "stated meanwhile": true} {
		t.Run(name, func(t *testing.T) {
			run(t, func(t *testing.T, path string, log *memory, start func() *Keeper) {
				if err := os.MkdirAll(filepath.Join(path, "inside"), 0o755); err != nil {
					t.Fatal(err)
				}
				log.write("old")
				var again func() bool
				keeper := &Keeper{store: log, now: log.now}
				keeper.reread = func(read func() bool) { again = read }
				keeper.Load(path)
				time.Sleep(time.Second)
				log.write("new")
				if again == nil {
					t.Fatal("a deadline that would not read counts as none")
				}
				expect(t, "while unread", keeper.Lines(), "new")
				if err := os.RemoveAll(path); err != nil {
					t.Fatal(err)
				}
				if stated {
					keeper.Set(0)
				}
				if err := jsonstore.Save(path, record{UntilMillis: in(0)}); err != nil {
					t.Fatal(err)
				}

				if !again() {
					t.Fatal("the deadline did not read again")
				}

				if stated {
					expect(t, "the one stated stands", keeper.Lines(), "old", "new")
					return
				}
				expect(t, "the one read", keeper.Lines())
			})
		})
	}
}
