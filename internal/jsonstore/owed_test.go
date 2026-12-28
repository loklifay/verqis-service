package jsonstore

import (
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"verqis-service/internal/within"
)

var quick = Pace{First: time.Millisecond, Last: time.Millisecond}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); !done(); {
		if time.Now().After(deadline) {
			t.Fatalf("%s never happened", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// blocked stands a directory where the document goes, which no rename replaces.
func blocked(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "networks.json")
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o755); err != nil {
		t.Fatalf("could not stand a directory in the way: %v", err)
	}
	return path
}

func holds(path, want string) func() bool {
	return func() bool { return Load[mode](path).Mode == want }
}

func TestAWriteThatFailedIsTriedAgainUntilItGoesDown(t *testing.T) {
	path := blocked(t)
	owed := OwedWrite{What: "test", Pace: quick}

	if err := owed.Put(func() error { return Save(path, mode{Mode: "soft"}) }); err == nil {
		t.Fatal("a write over a directory went down")
	}
	if !owed.Owed() {
		t.Error("a failed write is not owed")
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "the owed write", holds(path, "soft"))
	waitFor(t, "the debt settled", func() bool { return !owed.Owed() })
}

func TestARetryPutsDownTheLatestWriteHanded(t *testing.T) {
	path := blocked(t)
	owed := OwedWrite{What: "test", Pace: Pace{First: time.Hour}}
	_ = owed.Put(func() error { return Save(path, mode{Mode: "strict"}) })
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}

	if err := owed.Put(func() error { return Save(path, mode{Mode: "off"}) }); err != nil {
		t.Fatalf("the newer write failed: %v", err)
	}

	if kept := Load[mode](path).Mode; kept != "off" {
		t.Errorf("mode = %q, want the one handed last", kept)
	}
	if owed.Owed() {
		t.Error("the newer write left the older one owed")
	}
}

// Two callers whose writes finish in the reverse order still leave the later
// change on disk.
func TestAWriteHandedDuringAnotherLandsAfterIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "networks.json")
	owed := OwedWrite{What: "test"}
	entered, release := make(chan struct{}), make(chan struct{})

	var first sync.WaitGroup
	first.Go(func() {
		_ = owed.Put(func() error {
			close(entered)
			<-release
			return Save(path, mode{Mode: "strict"})
		})
	})
	within.Receive(t, entered, "the first write under way")
	var second sync.WaitGroup
	second.Go(func() {
		_ = owed.Put(func() error { return Save(path, mode{Mode: "off"}) })
	})
	waitFor(t, "the second write handed", func() bool {
		owed.mutex.Lock()
		defer owed.mutex.Unlock()
		return owed.handed == 2
	})
	close(release)
	within.Wait(t, &first, "the first write to return")
	within.Wait(t, &second, "the second write to return")

	if kept := Load[mode](path).Mode; kept != "off" {
		t.Errorf("mode = %q, want the one handed last", kept)
	}
}

func TestTheWaitGrowsUpToItsBound(t *testing.T) {
	pace := Pace{First: time.Second, Last: 5 * time.Second}
	var waits []time.Duration
	for failed := range 5 {
		waits = append(waits, pace.Wait(failed))
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits = %v, want %v", waits, want)
		}
	}
}

func TestARereadStopsOnceItIsDone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mutex sync.Mutex
		reads := 0
		quick.Reread(func() bool {
			mutex.Lock()
			defer mutex.Unlock()
			reads++
			return reads == 3
		})

		waitFor(t, "three reads", func() bool {
			mutex.Lock()
			defer mutex.Unlock()
			return reads >= 3
		})
		time.Sleep(20 * time.Millisecond)
		mutex.Lock()
		defer mutex.Unlock()
		if reads != 3 {
			t.Errorf("reads = %d, want none after the one that was done", reads)
		}
	})
}

func TestOnlyAFailedReadIsWorthAnother(t *testing.T) {
	directory := t.TempDir()
	if _, err := Read[mode](filepath.Join(directory, "missing.json")); Unreadable(err) {
		t.Error("a missing document counts as one that would not read")
	}
	torn := filepath.Join(directory, "torn.json")
	if err := os.WriteFile(torn, []byte(`{"mode":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read[mode](torn); Unreadable(err) {
		t.Error("a torn document counts as one a later read may get past")
	}
	if _, err := Read[mode](directory); !Unreadable(err) {
		t.Errorf("a read that failed counts as final: %v", err)
	}
}

func TestOnlyADocumentThatWouldNotReadIsRecalledLater(t *testing.T) {
	var retry func() bool
	var applied []string
	recall := func(path string) {
		Recall(path, "test", func(read func() bool) { retry = read },
			func(value mode) { applied = append(applied, value.Mode) })
	}

	recall(filepath.Join(t.TempDir(), "missing.json"))
	torn := filepath.Join(t.TempDir(), "torn.json")
	if err := os.WriteFile(torn, []byte(`{"mode":`), 0o600); err != nil {
		t.Fatal(err)
	}
	recall(torn)
	if retry != nil || !slices.Equal(applied, []string{"", ""}) {
		t.Fatalf("applied %q, want the zero value of a missing and of a torn document at once", applied)
	}

	path := blocked(t)
	recall(path)
	if retry == nil || len(applied) != 2 {
		t.Fatalf("applied %q of a document that would not read", applied)
	}
	if retry() {
		t.Error("a read that failed again was the last")
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, mode{Mode: "strict"}); err != nil {
		t.Fatal(err)
	}
	if !retry() || !slices.Equal(applied[2:], []string{"strict"}) {
		t.Errorf("applied %q once it read, want strict", applied[2:])
	}
}

func TestADebtCountsAsFailingOnlyOnceARetryFailedToo(t *testing.T) {
	path := blocked(t)
	var heard sync.WaitGroup
	heard.Add(2)
	owed := OwedWrite{What: "test", Pace: quick, OnFailing: heard.Done}

	_ = owed.Put(func() error { return Save(path, mode{Mode: "soft"}) })
	if owed.Failing() {
		t.Error("one failure counts as failing")
	}
	waitFor(t, "a failing debt", owed.Failing)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "the debt settled", func() bool { return !owed.Owed() })
	within.Wait(t, &heard, "both failing notices")
	if owed.Failing() {
		t.Error("a settled debt still counts as failing")
	}
}

// A write that went down while a newer one waits behind it leaves the debt as it was.
func TestAFailingDebtStaysFailingWhileANewerWriteWaitsBehindAnOlderThatLanded(t *testing.T) {
	path := blocked(t)
	owed := OwedWrite{What: "test", Pace: Pace{First: time.Hour}}
	for range failingAfter {
		_ = owed.Put(func() error { return Save(path, mode{Mode: "soft"}) })
	}
	if !owed.Failing() {
		t.Fatal("the failures in a row did not make the debt failing")
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	secondEntered, secondRelease := make(chan struct{}), make(chan struct{})
	var puts sync.WaitGroup
	puts.Go(func() {
		_ = owed.Put(func() error {
			close(entered)
			<-release
			return Save(path, mode{Mode: "strict"})
		})
	})
	within.Receive(t, entered, "the older write under way")
	puts.Go(func() {
		_ = owed.Put(func() error {
			close(secondEntered)
			<-secondRelease
			return Save(path, mode{Mode: "off"})
		})
	})
	waitFor(t, "the newer write handed", func() bool {
		owed.mutex.Lock()
		defer owed.mutex.Unlock()
		return owed.handed == failingAfter+2
	})

	close(release)
	within.Receive(t, secondEntered, "the newer write under way")
	if !owed.Failing() {
		t.Error("the older write landing ended a debt the newer one still owes")
	}
	close(secondRelease)

	within.Wait(t, &puts, "both writes to return")
	if owed.Owed() || owed.Failing() {
		t.Error("the debt outlived both writes")
	}
}
