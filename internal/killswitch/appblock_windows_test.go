package killswitch

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// The test's own executable stands in for a blocked program: it reaches nothing
// past the loopback for the moment the set stands, and the session takes it away.
func TestWindowsTakesTheAppBlockAndNamesNoProgramItCannotFind(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	set := &wfpAppBlockSet{}
	defer set.release()

	gone := filepath.Join(t.TempDir(), "gone.exe")
	named, err := set.install(planAppBlock([]string{executable, gone}, 1, prefixes(t, "192.168.0.0/16", "fe80::/10")))
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip(elevationSkip)
	}
	if err != nil {
		t.Fatalf("the engine refused the set: %v", err)
	}
	if named != 1 {
		t.Errorf("named %d programs, one of two is on disk", named)
	}

	if _, err := set.install(planAppBlock([]string{gone}, 1, nil)); !errors.Is(err, errNoChosenProgram) {
		t.Errorf("a list of nothing on disk answered %v", err)
	}
}
