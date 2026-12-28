//go:build !windows

package crashes

import "time"

// ProgramCrashes answers nothing: only Windows keeps such events.
func ProgramCrashes(time.Time, int) []ProgramCrash { return nil }
