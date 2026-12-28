package logging

import (
	"bytes"
	"errors"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"verqis-service/internal/sparsefile"
	"verqis.local/netkit/redact"
	"verqis.local/netkit/redact/redacttest"
)

// releaseCrashOutput restores the process-wide crash reporter after a test.
func releaseCrashOutput(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
		if crashOutput != nil {
			crashOutput.Close()
			crashOutput = nil
		}
		stacksMutex.Lock()
		stacksPath, lastStacks = "", time.Time{}
		stacksMutex.Unlock()
	})
}

func TestTheCrashLogIsReadyForThePanicThatEndsTheProcess(t *testing.T) {
	dir := t.TempDir()
	releaseCrashOutput(t)

	if err := CaptureCrashes(dir); err != nil {
		t.Fatalf("the crash log was not opened: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, crashFileName)); err != nil {
		t.Errorf("the crash log is not on disk: %v", err)
	}
	if crashOutput == nil {
		t.Error("the crash file was not kept open for the runtime to write into")
	}
}

func TestTheCrashLogIsAppendedToNotTruncated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, crashFileName)
	if err := os.WriteFile(path, []byte("an earlier crash\n"), 0o600); err != nil {
		t.Fatalf("could not seed the crash log: %v", err)
	}
	releaseCrashOutput(t)

	if err := CaptureCrashes(dir); err != nil {
		t.Fatalf("the crash log was not opened: %v", err)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("could not read the crash log: %v", err)
	}
	if !strings.Contains(string(content), "an earlier crash") {
		t.Error("opening the crash log threw away the crash already in it")
	}
}

func TestTheCrashLogRotatesPastTheCap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, crashFileName)
	seed := append(bytes.Repeat([]byte("filler\n"), crashLogCap/7), "an old crash\n"...)
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatalf("could not seed the crash log: %v", err)
	}
	releaseCrashOutput(t)

	if err := CaptureCrashes(dir); err != nil {
		t.Fatalf("the crash log was not opened: %v", err)
	}

	rotated, err := os.ReadFile(path + ".old")
	if err != nil {
		t.Fatalf("the oversized crash log was not moved aside: %v", err)
	}
	if !strings.Contains(string(rotated), "an old crash") {
		t.Error("the rotated copy is not the crash log that was there")
	}
	fresh, err := os.Stat(path)
	if err != nil {
		t.Fatalf("no fresh crash log after rotation: %v", err)
	}
	if fresh.Size() != 0 {
		t.Errorf("the fresh crash log already holds %d bytes", fresh.Size())
	}
}

func TestACrashLogAnOlderBuildLeftKeepsOnlyItsNewestLinesAside(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, crashFileName)
	sparsefile.Write(t, path, 500<<20, "", "\npanic: the newest crash\n")
	releaseCrashOutput(t)

	if err := CaptureCrashes(dir); err != nil {
		t.Fatalf("the crash log was not opened: %v", err)
	}

	rotated, err := os.ReadFile(path + ".old")
	if err != nil || string(rotated) != "panic: the newest crash\n" {
		t.Fatalf("the rotated crash log holds %d bytes: %v", len(rotated), err)
	}
	if fresh, err := os.Stat(path); err != nil || fresh.Size() != 0 {
		t.Fatalf("the fresh crash log: %v", err)
	}
}

func TestAStacksLogAnOlderBuildLeftIsRotatedAtTheStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, stacksFileName)
	sparsefile.Write(t, path, 500<<20, "", "\nthe newest stacks\n")
	releaseCrashOutput(t)

	if err := CaptureCrashes(dir); err != nil {
		t.Fatalf("the crash log was not opened: %v", err)
	}

	rotated, err := os.ReadFile(path + ".old")
	if err != nil || string(rotated) != "the newest stacks\n" {
		t.Fatalf("the rotated stacks log holds %d bytes: %v", len(rotated), err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the oversized stacks log stays: %v", err)
	}
}

func TestReadTailTakesTheNewestWholeLinesOfAnOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	sparsefile.Write(t, path, 500<<20, "the oldest line\n", "\nthe one before\nthe newest\n")

	tail, err := ReadTail(path, 20)

	if err != nil || string(tail) != "the newest\n" {
		t.Fatalf("the tail reads %q: %v", tail, err)
	}
}

func TestReadEndsKeepsBothEndsOfAnOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	sparsefile.Write(t, path, 500<<20, "the first\npart of", "\nthe last\n")

	ends, err := ReadEnds(path, 64)

	if err != nil || string(ends) != "the first\nthe last\n" {
		t.Fatalf("the ends read %q: %v", ends, err)
	}
}

func TestABoundedReadKeepsWholeLinesOnlyPastItsLimit(t *testing.T) {
	for _, test := range []struct {
		name               string
		content            string
		wantTail, wantEnds string
	}{
		{"an empty file", "", "", ""},
		{"as long as the limit", "one\ntwo\nsix\n", "one\ntwo\nsix\n", "one\ntwo\nsix\n"},
		{"a byte longer", "one\ntwo\nfour\n", "two\nfour\n", "one\nfour\n"},
		{"one line alone", "nothing ends this line", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "service.log")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}

			if tail, err := ReadTail(path, 12); err != nil || string(tail) != test.wantTail {
				t.Errorf("the tail reads %q: %v", tail, err)
			}
			if ends, err := ReadEnds(path, 6); err != nil || string(ends) != test.wantEnds {
				t.Errorf("the ends read %q: %v", ends, err)
			}
		})
	}
}

// corpusPath is the redaction corpus the client's tests read too.
// Without the client checkout beside this repository the test is skipped.
const corpusPath = "../../../verqis-client/test/core/logging/redaction_cases.json"

func TestRedactAgreesWithTheClient(t *testing.T) {
	for _, testCase := range redacttest.Read(t, corpusPath).Cases {
		testCase.Check(t, Redact(testCase.Line))
	}
}

func TestTheRingBufferHoldsNothingSensitive(t *testing.T) {
	logger := ring(t)

	log.Printf("peer(gYh65aoeHjOPUQbLAZQnnJgHnd2ljBDuJNjekrDUn5Y=) - Received handshake response")
	log.Printf("Routine: receive incoming IPv4 from 198.51.100.7:51820")

	for _, line := range stored(t, logger) {
		if strings.Contains(line, "gYh65aoeHjOPUQbLAZQnnJgHnd2ljBDuJNjekrDUn5Y=") {
			t.Errorf("a key reached the file: %q", line)
		}
		if strings.Contains(line, "198.51.100.7") {
			t.Errorf("an endpoint reached the file: %q", line)
		}
	}
	if len(stored(t, logger)) != 2 {
		t.Errorf("the buffer holds %d lines, want 2", len(stored(t, logger)))
	}
}

func TestPrintfGoesThroughTheSameSeam(t *testing.T) {
	logger := ring(t)

	Printf("could not reach %s", "203.0.113.9")

	lines := stored(t, logger)
	if len(lines) != 1 {
		t.Fatalf("the buffer holds %d lines, want 1", len(lines))
	}
	if !strings.Contains(lines[0], redact.Placeholder) || strings.Contains(lines[0], "203.0.113.9") {
		t.Errorf("stored %q", lines[0])
	}
}

func TestClearMovesTheFloor(t *testing.T) {
	ring(t)

	Printf("before one")
	Printf("before two")
	Clear()
	if lines := Lines(); len(lines) != 0 {
		t.Fatalf("cleared and still reported %v", lines)
	}

	Printf("after")
	lines := Lines()
	if len(lines) != 1 || !strings.Contains(lines[0], "after") {
		t.Errorf("after the floor moved: %v", lines)
	}
}

func TestLinesReturnsEverythingInOrder(t *testing.T) {
	ring(t)

	written := []string{"one", "two", "three", "four", "five"}
	for _, text := range written {
		Printf("%s", text)
	}

	lines := Lines()
	if len(lines) != len(written) {
		t.Fatalf("got %d lines, want %d", len(lines), len(written))
	}
	for index, text := range written {
		if !strings.Contains(lines[index], text) {
			t.Errorf("line %d is %q, want %q in it", index, lines[index], text)
		}
	}
}

func TestLinesLeadWithTheirMomentInUTC(t *testing.T) {
	ring(t)

	before := time.Now().UTC().Truncate(time.Millisecond)
	Printf("stamped")
	after := time.Now().UTC()

	lines := Lines()
	if len(lines) != 1 || len(lines[0]) <= len(lineStamp) {
		t.Fatalf("got %q", lines)
	}
	moment, err := time.Parse(lineStamp, lines[0][:len(lineStamp)])
	if err != nil {
		t.Fatalf("the line %q leads with no moment: %v", lines[0], err)
	}
	if moment.Before(before) || moment.After(after) {
		t.Errorf("the moment %v is outside %v…%v", moment, before, after)
	}
	if !strings.HasSuffix(lines[0], "stamped") {
		t.Errorf("the line lost its text: %q", lines[0])
	}
}

func TestReportPanicKeepsTheStackShort(t *testing.T) {
	logger := ring(t)

	func() {
		defer Recover("a test")
		panic("something gave way")
	}()

	lines := stored(t, logger)
	if len(lines) == 0 {
		t.Fatal("the panic was not written down")
	}
	if !strings.Contains(lines[0], "panic in a test: something gave way") {
		t.Errorf("the first line is %q", lines[0])
	}
	if len(lines) > stackDepth+1 {
		t.Errorf("the panic took %d lines, want at most %d", len(lines), stackDepth+1)
	}
}

func TestRecoverIntoTellsTheOwner(t *testing.T) {
	ring(t)
	t.Cleanup(clearFailures)
	died := make(chan error, 1)

	func() {
		defer RecoverInto("a test loop", func(err error) { died <- err })
		panic("something gave way")
	}()

	select {
	case err := <-died:
		if !strings.Contains(err.Error(), "panic in a test loop: something gave way") {
			t.Errorf("the owner heard %q", err)
		}
	default:
		t.Fatal("the owner was not told the loop is gone")
	}
}

func TestRecoverIntoIsQuietWithoutAPanic(t *testing.T) {
	func() {
		defer RecoverInto("a test loop", func(err error) {
			t.Errorf("a loop that returned was reported as dead: %v", err)
		})
	}()
}

func TestWriteStacksFillsTheStacksLogAndLeavesALine(t *testing.T) {
	logger := ring(t)
	t.Cleanup(clearFailures)
	dir := t.TempDir()
	releaseCrashOutput(t)
	if err := CaptureCrashes(dir); err != nil {
		t.Fatalf("the crash log was not opened: %v", err)
	}

	WriteStacks(LockStalled, "a test lock has been held for 1m0s")

	written, err := os.ReadFile(filepath.Join(dir, stacksFileName))
	if err != nil {
		t.Fatalf("the stacks log is unreadable: %v", err)
	}
	if !strings.Contains(string(written), "a test lock has been held for 1m0s") ||
		!strings.Contains(string(written), "TestWriteStacksFillsTheStacksLogAndLeavesALine") {
		t.Errorf("the stacks log holds %q", written)
	}
	if crashed, err := os.ReadFile(filepath.Join(dir, crashFileName)); err != nil || len(crashed) != 0 {
		t.Errorf("the crash log holds %d bytes: %v", len(crashed), err)
	}
	lines := stored(t, logger)
	if len(lines) != 1 || !strings.Contains(lines[0], stacksFileName) {
		t.Errorf("the ring holds %q", lines)
	}
}

func TestStacksAskedForAgainSoonAreNotWrittenTwice(t *testing.T) {
	logger := ring(t)
	t.Cleanup(clearFailures)
	dir := t.TempDir()
	releaseCrashOutput(t)
	if err := CaptureCrashes(dir); err != nil {
		t.Fatalf("the crash log was not opened: %v", err)
	}

	WriteStacks(LockStalled, "the first lock has been held for 1m0s")
	WriteStacks(LockStalled, "the second lock has been held for 1m0s")

	written, err := os.ReadFile(filepath.Join(dir, stacksFileName))
	if err != nil {
		t.Fatalf("the stacks log is unreadable: %v", err)
	}
	if strings.Contains(string(written), "the second lock") {
		t.Error("the stacks were written again a moment after the first")
	}
	if lines := stored(t, logger); len(lines) != 2 || !strings.Contains(lines[1], "the second lock") {
		t.Errorf("the ring holds %q", lines)
	}
}

func TestTheStacksLogRotatesPastTheCap(t *testing.T) {
	ring(t)
	t.Cleanup(clearFailures)
	dir := t.TempDir()
	path := filepath.Join(dir, stacksFileName)
	seed := append(bytes.Repeat([]byte("filler\n"), crashLogCap/7), "old stacks\n"...)
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatalf("could not seed the stacks log: %v", err)
	}
	releaseCrashOutput(t)
	if err := CaptureCrashes(dir); err != nil {
		t.Fatalf("the crash log was not opened: %v", err)
	}

	WriteStacks(LockStalled, "a test lock has been held for 1m0s")

	rotated, err := os.ReadFile(path + ".old")
	if err != nil || !strings.HasSuffix(string(rotated), "old stacks\n") {
		t.Errorf("the oversized stacks log was not moved aside: %v", err)
	}
	if fresh, err := os.Stat(path); err != nil || fresh.Size() >= crashLogCap {
		t.Errorf("the fresh stacks log: %v", err)
	}
}

// crashChild is the process TestARuntimeCrashStillReachesTheCrashLog starts: it
// captures crashes into the directory named and dies of a panic.
const crashChild = "VERQIS_CRASH_CHILD_DIR"

func TestARuntimeCrashStillReachesTheCrashLog(t *testing.T) {
	if dir := os.Getenv(crashChild); dir != "" {
		if err := CaptureCrashes(dir); err != nil {
			os.Exit(2)
		}
		WriteStacks(LockStalled, "a lock held before the crash")
		panic("the child crashes")
	}
	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestARuntimeCrashStillReachesTheCrashLog$")
	child.Env = append(os.Environ(), crashChild+"="+dir)
	if err := child.Run(); err == nil {
		t.Fatal("the child did not crash")
	}

	crashed, err := os.ReadFile(filepath.Join(dir, crashFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(crashed), "the child crashes") {
		t.Errorf("the crash log holds %q", crashed)
	}
	if stacks, err := os.ReadFile(filepath.Join(dir, stacksFileName)); err != nil ||
		!strings.Contains(string(stacks), "a lock held before the crash") {
		t.Errorf("the stacks log: %v", err)
	}
}
