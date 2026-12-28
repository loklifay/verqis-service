package logging

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-windows/v3/ringlogger"
)

// ring gives one test its own buffer in place of the process-wide one.
func ring(t *testing.T) *ringlogger.Ringlogger {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log.bin")
	logger, err := ringlogger.NewRinglogger(path, "TST")
	if err != nil {
		t.Fatalf("no ring log: %v", err)
	}
	ringlogger.Global, ringPath = logger, path
	log.SetOutput(redacting{logger})
	floor.Store(nil)

	t.Cleanup(func() {
		log.SetOutput(redacting{os.Stderr})
		ringlogger.Global, ringPath = nil, ""
		floor.Store(nil)
		logger.Close()
	})
	return logger
}

func stored(t *testing.T, logger *ringlogger.Ringlogger) []string {
	t.Helper()
	followed, _ := logger.FollowFromCursor(ringlogger.CursorAll)
	lines := make([]string, 0, len(followed))
	for _, entry := range followed {
		lines = append(lines, entry.Line)
	}
	return lines
}

func TestLinesWithoutABufferAnswersNothing(t *testing.T) {
	ringlogger.Global = nil
	if lines := Lines(); lines != nil {
		t.Errorf("got %v with no buffer", lines)
	}
	Clear()
}

// restartRing is the service starting again over the ring file at [path] with
// its data in [directory].
func restartRing(t *testing.T, old *ringlogger.Ringlogger, path, directory string) {
	t.Helper()
	old.Close()
	logger, err := ringlogger.NewRinglogger(path, "TST")
	if err != nil {
		t.Fatalf("the ring did not open again: %v", err)
	}
	t.Cleanup(func() { logger.Close() })
	ringlogger.Global = logger
	log.SetOutput(redacting{logger})
	floor.Store(nil)
	KeepFloor(directory)
}

func TestAClearedLogStaysClearedAfterARestart(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "log.bin")
	logger, err := ringlogger.NewRinglogger(path, "TST")
	if err != nil {
		t.Fatalf("no ring log: %v", err)
	}
	ringlogger.Global = logger
	t.Cleanup(func() {
		log.SetOutput(redacting{os.Stderr})
		ringlogger.Global = nil
		floor.Store(nil)
		floorPath.Store(nil)
	})
	floor.Store(nil)
	KeepFloor(directory)
	log.SetOutput(redacting{logger})
	Printf("before the clear")
	Clear()

	restartRing(t, logger, path, directory)
	Printf("after the restart")

	lines := Lines()
	if len(lines) != 1 || !strings.Contains(lines[0], "after the restart") {
		t.Errorf("after the restart the log reads %v", lines)
	}
}

func TestAFloorThatCouldNotBeKeptIsReportedAndTheLinesStayHidden(t *testing.T) {
	directory := t.TempDir()
	logger, err := ringlogger.NewRinglogger(filepath.Join(directory, "log.bin"), "TST")
	if err != nil {
		t.Fatalf("no ring log: %v", err)
	}
	ringlogger.Global = logger
	t.Cleanup(func() {
		log.SetOutput(redacting{os.Stderr})
		ringlogger.Global = nil
		logger.Close()
		floor.Store(nil)
		floorPath.Store(nil)
	})
	floor.Store(nil)
	KeepFloor(filepath.Join(directory, "gone"))
	log.SetOutput(redacting{logger})
	Printf("before the clear")

	if err := Clear(); err == nil {
		t.Error("a floor that was not written was reported as kept")
	}
	for _, line := range Lines() {
		if strings.Contains(line, "before the clear") {
			t.Errorf("the cleared line is still shown: %q", line)
		}
	}
}

func TestAFloorTheRingWroteOverHidesNothing(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "log.bin")
	logger, err := ringlogger.NewRinglogger(path, "TST")
	if err != nil {
		t.Fatalf("no ring log: %v", err)
	}
	ringlogger.Global = logger
	t.Cleanup(func() {
		log.SetOutput(redacting{os.Stderr})
		ringlogger.Global = nil
		floor.Store(nil)
		floorPath.Store(nil)
	})
	floor.Store(nil)
	KeepFloor(directory)
	log.SetOutput(redacting{logger})
	Printf("before the clear")
	Clear()
	for range ringLines {
		Printf("after the clear")
	}

	restartRing(t, logger, path, directory)

	if lines := Lines(); len(lines) != ringLines {
		t.Errorf("after the restart the log reads %d lines, want the whole ring", len(lines))
	}
}

func TestAClearedLogShowsTheNewLinesOnceTheRingCameAround(t *testing.T) {
	for _, written := range []int{ringLines - 1, ringLines, ringLines + 1} {
		ring(t)
		Printf("before the clear")
		Clear()
		for line := range written {
			Printf("after the clear %d", line)
		}

		lines := Lines()

		kept := min(written, ringLines)
		if len(lines) != kept {
			t.Errorf("after %d lines the log reads %d, want %d", written, len(lines), kept)
			continue
		}
		if first, last := fmt.Sprintf(" %d", written-kept), fmt.Sprintf(" %d", written-1); !strings.HasSuffix(lines[0], first) || !strings.HasSuffix(lines[kept-1], last) {
			t.Errorf("after %d lines the log runs from %q to %q", written, lines[0], lines[kept-1])
		}
	}
}
