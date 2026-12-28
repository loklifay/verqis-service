// Package logging is the service's only log seam, every line passes through
// [Redact].
package logging

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"verqis.local/netkit/redact"
)

// The standard logger is the seam, so library lines are redacted too. Until [Init]
// it writes to stderr.
func init() {
	log.SetOutput(redacting{os.Stderr})
}

const crashFileName = "crash.log"

// crashLogCap is where the crash log is rotated on open. A process writes at most
// one report.
const crashLogCap = 1 << 20

// crashOutput stays open for the life of the process: the runtime writes to its
// descriptor.
var crashOutput *os.File

// CaptureCrashes points the runtime crash reporter at crash.log in [dir], which,
// unlike the 2048-line ring, survives the restart. It appends and rotates past
// [crashLogCap]. [WriteStacks] writes beside it from then on.
func CaptureCrashes(dir string) error {
	stacksMutex.Lock()
	stacksPath = filepath.Join(dir, stacksFileName)
	rotateCrashLog(stacksPath)
	stacksMutex.Unlock()
	path := filepath.Join(dir, crashFileName)
	rotateCrashLog(path)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if err := debug.SetCrashOutput(file, debug.CrashOptions{}); err != nil {
		file.Close()
		return err
	}
	crashOutput = file
	return nil
}

// rotateCrashLog moves the newest lines of an oversized crash or stacks log aside
// within [crashLogCap]. If that fails, the old file keeps growing.
func rotateCrashLog(path string) {
	info, err := os.Stat(path)
	if err != nil || info.Size() < crashLogCap {
		return
	}
	newest, err := ReadTail(path, crashLogCap)
	if err == nil {
		err = os.WriteFile(path+".old", newest, 0o600)
	}
	if err == nil {
		err = os.Remove(path)
	}
	if err != nil {
		Printf("the crash log was not rotated: %v", err)
	}
}

const stacksCap = 1 << 20

const stacksFileName = "stacks.log"

// stacksEvery spaces the dumps: one holds every goroutine, so a stall several
// locks report needs only the first.
var stacksEvery = 10 * time.Minute

var (
	stacksMutex sync.Mutex
	stacksPath  string
	lastStacks  time.Time
)

// WriteStacks writes every goroutine's stack to stacks.log beside the crash log
// under [why]. A dump in the 2048-line ring would push out the session that led
// to it, and the crash log would outgrow [crashLogCap]. The file rotates past the same cap.
func WriteStacks(kind Kind, why string) {
	stacksMutex.Lock()
	defer stacksMutex.Unlock()
	if !lastStacks.IsZero() && time.Since(lastStacks) < stacksEvery {
		Unexpected(kind, "%s; the stacks written %s ago stand for these",
			why, time.Since(lastStacks).Round(time.Second))
		return
	}
	lastStacks = time.Now()
	buffer := make([]byte, stacksCap)
	buffer = buffer[:runtime.Stack(buffer, true)]

	destination, name := io.Writer(os.Stderr), "stderr"
	if stacksPath != "" {
		rotateCrashLog(stacksPath)
		file, err := os.OpenFile(stacksPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			Printf("the stacks cannot be written to %s: %v", stacksFileName, err)
		} else {
			defer file.Close()
			destination, name = file, stacksFileName
		}
	}
	Unexpected(kind, "%s; the stacks of every goroutine are in %s", why, name)
	_, _ = fmt.Fprintf(destination, "%s %s\n\n%s\n\n",
		lastStacks.UTC().Format(lineStamp), Redact(why), Redact(string(buffer)))
}

type redacting struct{ inner io.Writer }

func (r redacting) Write(line []byte) (int, error) {
	if _, err := io.WriteString(r.inner, Redact(string(line))); err != nil {
		return 0, err
	}
	return len(line), nil
}

// Redact hides keys, access ids, links and addresses, leaving the same alias
// wherever the same value was once [KeepAliasKey] has a key.
func Redact(text string) string {
	return redact.Apply(text, redact.Default, currentAliasKey())
}

func Printf(format string, args ...any) {
	log.Printf(format, args...)
}

// stackDepth keeps a panic stack from pushing the session out of the 2048-line
// ring.
const stackDepth = 24

// Recover logs a panic instead of ending the process. Deferred in every
// goroutine: a dead process drops the kill switch session while the tunnel
// keeps carrying traffic.
func Recover(where string) {
	if reason := recover(); reason != nil {
		ReportPanic(where, reason)
	}
}

// RecoverInto is [Recover] that also tells the owner the goroutine is gone.
func RecoverInto(where string, died func(error)) {
	if reason := recover(); reason != nil {
		ReportPanic(where, reason)
		died(fmt.Errorf("panic in %s: %v", where, reason))
	}
}

// ReportPanic logs a recovered panic one frame per line: the ring truncates lines
// at 512 bytes.
func ReportPanic(where string, reason any) {
	Printf("panic in %s: %v", where, reason)
	remember(Kind{Scope: "panic", Name: where}, time.Now())
	frames := strings.Split(strings.TrimSpace(string(debug.Stack())), "\n")
	if len(frames) > stackDepth {
		frames = frames[:stackDepth]
	}
	for _, frame := range frames {
		Printf("  %s", strings.TrimSpace(frame))
	}
}

const lineStamp = "2006-01-02 15:04:05.000"

var (
	clearMutex sync.Mutex

	// aliasesOwed marks a wipe whose aliases were not replaced, guarded by [clearMutex].
	aliasesOwed bool
)

// Expire wipes the lines written up to [until] out of the store itself. Later
// ones stay: the log is always written, and only the lines before went past
// their lifetime.
func Expire(until time.Time) error {
	clearMutex.Lock()
	defer clearMutex.Unlock()
	wiped, err := wipeRing(until)
	aliasesOwed = aliasesOwed || wiped > 0
	if err != nil || !aliasesOwed {
		return err
	}
	return replaceAliases()
}

func replaceAliases() error {
	err := rotateAliasKey()
	aliasesOwed = err != nil
	if err != nil {
		return fmt.Errorf("the log alias key was not replaced: %w", err)
	}
	return nil
}

// Clear drops everything written so far out of what [LinesAfter] reports, and the
// failures with it. The lines stay hidden for this run even when it fails, the
// error says what a restart or the aliases may still give back.
func Clear() error {
	clearMutex.Lock()
	defer clearMutex.Unlock()
	clearFailures()
	err := errors.Join(clearRing(), replaceAliases())
	if err != nil {
		Printf("the log was cleared only in part: %v", err)
	}
	return err
}
