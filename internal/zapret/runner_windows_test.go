package zapret

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// installedFake lays a built stand-in where winws2 would be, pinned like the
// real one.
func installedFake(t *testing.T) *Store {
	t.Helper()
	store := &Store{Directory: filepath.Join(t.TempDir(), "zapret2"), Source: Source{Version: "test"}}
	binary := filepath.Join(store.VersionDirectory(), Executable)
	build := exec.Command("go", "build", "-o", binary, "./testdata/fakewinws")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the stand-in did not build: %v\n%s", err, output)
	}
	content, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	store.Source.Files = []File{{Path: Executable, SHA256: digestOf(content)}}
	return store
}

func TestARunIsUpOnceWinws2Captures(t *testing.T) {
	store := installedFake(t)

	run, err := store.Start(context.Background(), Invocation{
		Options: []string{"--filter-tcp=443", "--hostlist=../run/hosts-1.txt"},
		Files:   map[string][]byte{"hosts-1.txt": []byte("a.com\n")},
	})
	if err != nil {
		t.Fatalf("the run did not start: %v", err)
	}

	select {
	case <-run.Done():
		t.Fatalf("the run ended by itself: %v", run.Err())
	case <-time.After(200 * time.Millisecond):
	}
	hosts, err := os.ReadFile(filepath.Join(store.Directory, RunDirectory, "hosts-1.txt"))
	if err != nil || string(hosts) != "a.com\n" {
		t.Errorf("the hostlist reads %q, %v", hosts, err)
	}

	run.Stop()
	run.Stop()
	select {
	case <-run.Done():
	default:
		t.Error("the run is still going after being stopped")
	}
}

func TestARunThatExitsBeforeCapturingSaysWhy(t *testing.T) {
	store := installedFake(t)

	_, err := store.Start(context.Background(), Invocation{Options: []string{"--fail"}})

	if !errors.Is(err, ErrStartFailed) || !strings.Contains(err.Error(), "error opening filter") {
		t.Fatalf("the failure reads %v", err)
	}
}

func TestNothingStartsFromAChangedBinary(t *testing.T) {
	store := installedFake(t)
	if err := os.WriteFile(filepath.Join(store.VersionDirectory(), Executable), []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Start(context.Background(), Invocation{}); !errors.Is(err, ErrDigest) {
		t.Fatalf("a changed binary was started: %v", err)
	}
}

func TestNothingStartsWithoutTheComponent(t *testing.T) {
	store := &Store{Directory: t.TempDir(), Source: Release}

	if _, err := store.Start(context.Background(), Invocation{}); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("a run started with nothing installed: %v", err)
	}
}

func TestARunForgetsThePreviousRunsFiles(t *testing.T) {
	store := installedFake(t)
	first, err := store.Start(context.Background(), Invocation{Files: map[string][]byte{"hosts-2.txt": []byte("old.com\n")}})
	if err != nil {
		t.Fatal(err)
	}
	first.Stop()

	second, err := store.Start(context.Background(), Invocation{Files: map[string][]byte{"hosts-1.txt": []byte("new.com\n")}})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Stop()

	if _, err := os.Stat(filepath.Join(store.Directory, RunDirectory, "hosts-2.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the previous run's hostlist is still there")
	}
}

func TestASecondRunWaitsForTheFirst(t *testing.T) {
	store := installedFake(t)
	first, err := store.Start(context.Background(), Invocation{})
	if err != nil {
		t.Fatal(err)
	}

	if second, err := store.Start(context.Background(), Invocation{}); !errors.Is(err, ErrRunBusy) {
		if second != nil {
			second.Stop()
		}
		t.Fatalf("a second run started beside the first: %v", err)
	}
	first.Stop()

	third, err := store.Start(context.Background(), Invocation{})
	if err != nil {
		t.Fatalf("the run after a stop was refused: %v", err)
	}
	third.Stop()
}

// A search stopped while the driver loads must not leave winws2 coming up for
// nobody, nor hold the slot the next candidate needs.
func TestAStartCancelledBeforeCaptureLeavesNothingRunning(t *testing.T) {
	store := installedFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)

	started := time.Now()
	_, err := store.Start(ctx, Invocation{Options: []string{"--silent"}})

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the start answered %v, want the cancel", err)
	}
	if waited := time.Since(started); waited > 5*time.Second {
		t.Errorf("the cancel took %v to land", waited)
	}
	next, err := store.Start(context.Background(), Invocation{})
	if err != nil {
		t.Fatalf("the next run found the slot taken: %v", err)
	}
	next.Stop()
}

func TestARunThatEndsByItselfLetsGoOfItsJob(t *testing.T) {
	store := installedFake(t)
	var job windows.Handle
	assignToJob = func(handle windows.Handle, pid int) error {
		job = handle
		return assign(handle, pid)
	}
	t.Cleanup(func() { assignToJob = assign })

	run, err := store.Start(context.Background(), Invocation{Options: []string{"--exit"}})
	if err != nil {
		t.Fatalf("the run did not start: %v", err)
	}
	select {
	case <-run.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the run did not end by itself")
	}

	self := windows.CurrentProcess()
	var copied windows.Handle
	if err := windows.DuplicateHandle(self, job, self, &copied, 0, false, windows.DUPLICATE_SAME_ACCESS); err == nil {
		_ = windows.CloseHandle(copied)
		t.Error("the job outlived the run it was made for")
	}
}

func TestARunThatCannotBeTiedToTheServiceDoesNotStart(t *testing.T) {
	store := installedFake(t)
	pid := 0
	assignToJob = func(_ windows.Handle, child int) error {
		pid = child
		return errors.New("access denied")
	}
	t.Cleanup(func() { assignToJob = assign })

	_, err := store.Start(context.Background(), Invocation{Options: []string{"--filter-tcp=443"}})

	if !errors.Is(err, ErrStartFailed) {
		t.Fatalf("the start answered %v, want a failed start", err)
	}
	if process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid)); err == nil {
		event, _ := windows.WaitForSingleObject(process, 0)
		_ = windows.CloseHandle(process)
		if event != windows.WAIT_OBJECT_0 {
			t.Error("the untied winws2 is still running")
		}
	}
	assignToJob = assign
	run, err := store.Start(context.Background(), Invocation{Options: []string{"--filter-tcp=443"}})
	if err != nil {
		t.Fatalf("the next start found the slot taken: %v", err)
	}
	run.Stop()
}

func TestAStartFitsInItsAllowance(t *testing.T) {
	if startAllowance <= readyTimeout {
		t.Errorf("a candidate's start is allowed %s, winws2 is waited for %s", startAllowance, readyTimeout)
	}
}
