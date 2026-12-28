package logging

import (
	"sync"
	"time"
)

// Kind names a failure by part and event. Names stay stable across builds so
// that reports can be compared.
type Kind struct {
	Scope string
	Name  string
}

// The failures worth listing. Refusals from the outside world only go to the log.
var (
	FiltersRefused         = Kind{Scope: "killswitch", Name: "filters.refused"}
	FiltersStuck           = Kind{Scope: "killswitch", Name: "filters.stuck"}
	FiltersUnreadable      = Kind{Scope: "killswitch", Name: "filters.unreadable"}
	FiltersIncomplete      = Kind{Scope: "killswitch", Name: "filters.incomplete"}
	ModeUnreadable         = Kind{Scope: "killswitch", Name: "mode.unreadable"}
	FiltersMissing         = Kind{Scope: "killswitch", Name: "filters.missing"}
	SplitConfigStuck       = Kind{Scope: "splittunnel", Name: "config.stuck"}
	SplitDriverStuck       = Kind{Scope: "splittunnel", Name: "driver.stuck"}
	SplitDriverUninstalled = Kind{Scope: "splittunnel", Name: "driver.uninstallFailed"}
	SplitDriverUnavailable = Kind{Scope: "splittunnel", Name: "driver.installFailed"}
	SplitDriverUntaken     = Kind{Scope: "splittunnel", Name: "driver.takeFailed"}
	SplitDriverUnreturned  = Kind{Scope: "splittunnel", Name: "driver.returnFailed"}
	SplitStateUnreadable   = Kind{Scope: "splittunnel", Name: "state.unreadable"}
	TunnelConfigUnwritable = Kind{Scope: "tunnel", Name: "config.unwritable"}
	TunnelUnstartable      = Kind{Scope: "tunnel", Name: "service.unstartable"}
	TunnelUnstoppable      = Kind{Scope: "tunnel", Name: "service.unstoppable"}
	AdapterStuck           = Kind{Scope: "tunnel", Name: "adapter.stuck"}
	TunnelLeftover         = Kind{Scope: "tunnel", Name: "service.leftover"}
	RoutesUnrecorded       = Kind{Scope: "tunnel", Name: "routes.unrecorded"}
	NetworkUnwatched       = Kind{Scope: "tunnel", Name: "network.unwatched"}
	RegistrationUnrepaired = Kind{Scope: "service", Name: "registration.unrepaired"}
	ServiceUnstartable     = Kind{Scope: "service", Name: "start.failed"}
	ServiceUnstoppable     = Kind{Scope: "service", Name: "stop.stuck"}
	LockStalled            = Kind{Scope: "service", Name: "lock.stalled"}
	DpiEngineUnstartable   = Kind{Scope: "dpi", Name: "engine.unstartable"}
)

// Failure is a Kind and its moment, without the message.
type Failure struct {
	At   time.Time
	Kind Kind
}

// failuresKept matches the client's limit.
const failuresKept = 50

var failures struct {
	sync.Mutex
	kept  []Failure
	total int
}

// Unexpected logs like [Printf] and records the failure for the diagnostics
// snapshot.
func Unexpected(kind Kind, format string, args ...any) {
	Printf(format, args...)
	remember(kind, time.Now())
}

func remember(kind Kind, at time.Time) {
	failures.Lock()
	defer failures.Unlock()
	failures.total++
	if len(failures.kept) == failuresKept {
		failures.kept = failures.kept[1:]
	}
	failures.kept = append(failures.kept, Failure{At: at, Kind: kind})
}

// Failures returns the kept failures, oldest first, and the total ever recorded.
func Failures() ([]Failure, int) {
	failures.Lock()
	defer failures.Unlock()
	kept := make([]Failure, len(failures.kept))
	copy(kept, failures.kept)
	return kept, failures.total
}

func clearFailures() {
	failures.Lock()
	defer failures.Unlock()
	failures.kept = nil
	failures.total = 0
}
