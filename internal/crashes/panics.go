// Package crashes reads what ended this machine's programs abnormally, and how
// installs went, as fields: no message, path or argument leaves it.
package crashes

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"verqis-service/internal/logging"
)

// Panics is what crash.log holds. A process writes at most one report and the
// runtime stamps none, so the file's time is the last report's.
type Panics struct {
	Count int
	Last  time.Time

	// Kind is `panic` or `fatal error`, Function the first frame of the failing
	// goroutine outside the runtime, both of the last report.
	Kind     string
	Function string
}

// Stacks is what stacks.log holds: dumps of every goroutine the service wrote
// when a lock stalled.
type Stacks struct {
	Count int
	Last  time.Time
}

var (
	reportStart = regexp.MustCompile(`^(panic|fatal error): `)
	stacksStamp = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}) `)
	// A frame's arguments are words of memory, never kept.
	frameArguments = regexp.MustCompile(`\([^()]*\)$`)
)

// crashLogRead is the rotation cap of crash.log: a longer one is an older build's,
// read from its newest end.
const crashLogRead = 1 << 20

// ReadPanics reads crash.log in [dir], the zero value where there is none.
func ReadPanics(dir string) Panics {
	path := filepath.Join(dir, "crash.log")
	info, err := os.Stat(path)
	if err != nil {
		return Panics{}
	}
	content, err := logging.ReadTail(path, crashLogRead)
	if err != nil {
		return Panics{}
	}
	panics := parsePanics(string(content))
	if panics.Count > 0 {
		panics.Last = info.ModTime().UTC()
	}
	return panics
}

func parsePanics(content string) Panics {
	var panics Panics
	inGoroutine, found := false, false
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if match := reportStart.FindStringSubmatch(line); match != nil {
			panics.Count++
			panics.Kind, panics.Function = match[1], ""
			inGoroutine, found = false, false
			continue
		}
		if strings.HasPrefix(line, "goroutine ") {
			inGoroutine = !found && panics.Count > 0
			continue
		}
		if !inGoroutine || line == "" || strings.HasPrefix(line, "\t") {
			continue
		}
		function := frameArguments.ReplaceAllString(line, "")
		if strings.HasPrefix(function, "runtime.") || strings.HasPrefix(function, "panic") {
			continue
		}
		panics.Function, found, inGoroutine = function, true, false
	}
	if err := scanner.Err(); err != nil {
		logging.Printf("crashes: crash.log was read only in part: %v", err)
	}
	return panics
}

// ReadStacks reads stacks.log in [dir], whose every dump opens with its UTC time.
func ReadStacks(dir string) Stacks {
	file, err := os.Open(filepath.Join(dir, "stacks.log"))
	if err != nil {
		return Stacks{}
	}
	defer file.Close()
	var stacks Stacks
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		match := stacksStamp.FindStringSubmatch(scanner.Text())
		if match == nil {
			continue
		}
		at, err := time.Parse("2006-01-02 15:04:05.000", match[1])
		if err != nil {
			continue
		}
		stacks.Count++
		stacks.Last = at
	}
	if err := scanner.Err(); err != nil {
		logging.Printf("crashes: stacks.log was read only in part: %v", err)
	}
	return stacks
}
