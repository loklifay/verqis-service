package crashes

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"verqis-service/internal/logging"
)

// A bundle run's own log, not the `_000_<package>` logs beside it.
var installLogName = regexp.MustCompile(`^Verqis_\d{14}\.log$`)

// A run's own log and every log it wrote beside it share the stamp.
var installRun = regexp.MustCompile(`^(Verqis_\d{14})[._]`)

// InstallLogName is the log a run started at [at] writes, under the name
// [ReadInstalls] reads.
func InstallLogName(at time.Time) string {
	return "Verqis_" + at.Format("20060102150405") + ".log"
}

// PruneInstalls removes every run in [dir] but the [keep] newest, with the
// package logs beside each.
func PruneInstalls(dir string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var runs []string
	for _, entry := range entries {
		if match := installRun.FindStringSubmatch(entry.Name()); match != nil && !slices.Contains(runs, match[1]) {
			runs = append(runs, match[1])
		}
	}
	slices.Sort(runs)
	if len(runs) <= keep {
		return nil
	}
	stale := runs[:len(runs)-keep]
	var failed error
	for _, entry := range entries {
		match := installRun.FindStringSubmatch(entry.Name())
		if match == nil || !slices.Contains(stale, match[1]) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// installLogEnd bounds how much of each end of a Burn log is read: the plan opens
// it and the outcome closes it.
const installLogEnd = 256 << 10

// ReadInstalls reads the Burn logs in [dir], newest first, at most [limit].
func ReadInstalls(dir string, limit int) []Install {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		if installLogName.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	// The stamp in the name sorts as the time it was started.
	slices.Sort(names)
	slices.Reverse(names)
	var installs []Install
	for _, name := range names {
		if len(installs) == limit {
			break
		}
		content, err := logging.ReadEnds(filepath.Join(dir, name), installLogEnd)
		if err != nil {
			continue
		}
		if install, ok := ParseInstall(string(content), time.Local); ok {
			installs = append(installs, install)
		}
	}
	return installs
}
