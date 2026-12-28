package logging

import (
	"strings"
	"testing"
)

// empty resets the process-wide failure list for the test.
func empty(t *testing.T) {
	t.Helper()
	clearFailures()
	t.Cleanup(clearFailures)
}

func TestUnexpectedLogsTheLineAndRemembersTheKind(t *testing.T) {
	logger := ring(t)
	empty(t)

	Unexpected(FiltersRefused, "kill switch: could not install filters: %v",
		"the engine said no")

	lines := stored(t, logger)
	if len(lines) != 1 || !strings.Contains(lines[0], "could not install") {
		t.Fatalf("the log holds %q", lines)
	}
	kept, total := Failures()
	if total != 1 || len(kept) != 1 {
		t.Fatalf("%d kept of %d", len(kept), total)
	}
	if kept[0].Kind != FiltersRefused {
		t.Errorf("the kind is %+v", kept[0].Kind)
	}
	if kept[0].At.IsZero() {
		t.Error("the failure has no moment")
	}
}

func TestUnexpectedKeepsTheTailAndCountsPastIt(t *testing.T) {
	ring(t)
	empty(t)

	for written := 0; written < failuresKept+13; written++ {
		Unexpected(TunnelUnstartable, "number %d", written)
	}

	kept, total := Failures()
	if len(kept) != failuresKept {
		t.Errorf("%d kept", len(kept))
	}
	if total != failuresKept+13 {
		t.Errorf("%d in all", total)
	}
}

func TestAPanicIsRemembered(t *testing.T) {
	ring(t)
	empty(t)

	ReportPanic("the tunnel", "nothing to stop")

	kept, _ := Failures()
	if len(kept) != 1 {
		t.Fatalf("%d kept", len(kept))
	}
	if kept[0].Kind != (Kind{Scope: "panic", Name: "the tunnel"}) {
		t.Errorf("the kind is %+v", kept[0].Kind)
	}
}

func TestClearTakesTheFailuresWithIt(t *testing.T) {
	ring(t)
	empty(t)

	Unexpected(FiltersStuck, "they would not come off")
	Clear()

	if kept, total := Failures(); len(kept) != 0 || total != 0 {
		t.Errorf("%d kept of %d", len(kept), total)
	}
}

func TestEveryKindIsItsOwn(t *testing.T) {
	kinds := []Kind{
		FiltersRefused, FiltersStuck, FiltersUnreadable, FiltersIncomplete, ModeUnreadable, FiltersMissing,
		SplitConfigStuck, SplitDriverStuck, SplitDriverUninstalled, SplitDriverUnavailable, SplitStateUnreadable,
		TunnelConfigUnwritable, TunnelUnstartable, TunnelUnstoppable,
		AdapterStuck, TunnelLeftover, NetworkUnwatched, RegistrationUnrepaired,
		ServiceUnstartable, LockStalled, DpiEngineUnstartable,
	}
	seen := make(map[Kind]bool, len(kinds))
	for _, kind := range kinds {
		if kind.Scope == "" || kind.Name == "" {
			t.Errorf("%+v is half named", kind)
		}
		if seen[kind] {
			t.Errorf("%+v is declared twice", kind)
		}
		seen[kind] = true
	}
}
