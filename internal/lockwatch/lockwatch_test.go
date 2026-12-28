package lockwatch

import (
	"strings"
	"testing"
	"time"

	"verqis-service/internal/logging"
)

// watch shortens the limit and collects what would have gone to the crash log.
func watch(t *testing.T, shortened time.Duration) <-chan string {
	t.Helper()
	reports := make(chan string, 4)
	previousLimit, previousWrite := limit, writeStacks
	limit = shortened
	writeStacks = func(_ logging.Kind, why string) { reports <- why }
	t.Cleanup(func() { limit, writeStacks = previousLimit, previousWrite })
	return reports
}

func TestALockHeldPastTheLimitIsReportedByName(t *testing.T) {
	reports := watch(t, 20*time.Millisecond)
	mutex := Mutex{Name: "the tunnel lifecycle"}

	mutex.Lock()
	defer mutex.Unlock()

	select {
	case why := <-reports:
		if !strings.Contains(why, "the tunnel lifecycle has been held for") {
			t.Errorf("the report says %q", why)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a lock held past the limit went unreported")
	}
}

func TestALockLetGoInTimeIsNotReported(t *testing.T) {
	reports := watch(t, 200*time.Millisecond)
	var mutex Mutex
	turns := 0

	for range 5 {
		mutex.Lock()
		turns++
		mutex.Unlock()
	}
	if turns != 5 {
		t.Fatalf("the lock was taken %d times, want 5", turns)
	}

	select {
	case why := <-reports:
		t.Fatalf("a lock let go at once was reported: %q", why)
	case <-time.After(400 * time.Millisecond):
	}
}

func TestAReportForAnEarlierHoldIsDropped(t *testing.T) {
	reports := watch(t, time.Hour)
	var mutex Mutex

	mutex.Lock()
	mutex.report()
	mutex.Unlock()
	mutex.report()

	select {
	case why := <-reports:
		t.Fatalf("a hold shorter than the limit was reported: %q", why)
	default:
	}
}
