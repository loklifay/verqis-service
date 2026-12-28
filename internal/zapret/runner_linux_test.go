package zapret

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
)

// installedFake lays a built stand-in where nfqws2 would be, beside the files
// a run copies, all pinned like the real ones. The run's capture goes into
// the container's own namespace.
func installedFake(t *testing.T) *Store {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := SweepCapture(); err != nil {
		t.Skipf("no nftables here: %v", err)
	}
	root := t.TempDir()
	store := &Store{
		Directory: filepath.Join(root, "zapret2"),
		Source:    Source{Version: "test"},
		Runs:      filepath.Join(root, "run", "zapret2"),
	}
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
	for _, name := range runCopies {
		content := []byte("-- " + name)
		path := filepath.Join(store.VersionDirectory(), filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		store.Source.Files = append(store.Source.Files, File{Path: name, SHA256: digestOf(content)})
	}
	return store
}

func captureStanding(t *testing.T) bool {
	t.Helper()
	connection, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	standing, err := captureStands(connection)
	if err != nil {
		t.Fatal(err)
	}
	return standing
}

var onLoopback = Capture{TCPPorts: []string{"443"}, UDPPorts: []string{"443"}, Interfaces: []uint32{1}}

func TestARunIsTheSandboxUsersAndCapturesUntilStopped(t *testing.T) {
	store := installedFake(t)

	run, err := store.Start(context.Background(), Invocation{
		Options: []string{"--filter-tcp=443", "--hostlist=hosts-1.txt"},
		Files:   map[string][]byte{"hosts-1.txt": []byte("a.com\n")},
		Capture: onLoopback,
	})
	if err != nil {
		t.Fatalf("the run did not start: %v", err)
	}

	select {
	case <-run.Done():
		t.Fatalf("the run ended by itself: %v", run.Err())
	case <-time.After(200 * time.Millisecond):
	}
	for _, name := range append([]string{"hosts-1.txt", optionFile}, runCopies...) {
		path := filepath.Join(store.Runs, filepath.FromSlash(name))
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("%s is not in the run: %v", name, err)
			continue
		}
		if owner := info.Sys().(*syscall.Stat_t); owner.Uid != SandboxUser || owner.Gid != SandboxUser {
			t.Errorf("%s belongs to %d:%d", name, owner.Uid, owner.Gid)
		}
	}
	if !captureStanding(t) {
		t.Error("the run captures nothing")
	}

	run.Stop()
	run.Stop()
	select {
	case <-run.Done():
	default:
		t.Error("the run is still going after being stopped")
	}
	if captureStanding(t) {
		t.Error("the capture outlived the run")
	}
}

func TestACaptureTakenFromOutsideIsLaidAgainWhileTheRunLasts(t *testing.T) {
	store := installedFake(t)
	run, err := store.Start(context.Background(), Invocation{Options: []string{"--filter-tcp=443"}, Capture: onLoopback})
	if err != nil {
		t.Fatalf("the run did not start: %v", err)
	}
	defer run.Stop()
	connection, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	connection.DelTable(captureOf())
	if err := connection.Flush(); err != nil {
		t.Fatal(err)
	}

	RestandCapture()
	if !captureStanding(t) {
		t.Error("the run captures nothing after its table was taken")
	}

	run.Stop()
	RestandCapture()
	if captureStanding(t) {
		t.Error("the capture stands again after the run")
	}
}

func TestARunThatEndsByItselfTakesItsCaptureAlong(t *testing.T) {
	store := installedFake(t)

	run, err := store.Start(context.Background(), Invocation{Options: []string{"--exit"}, Capture: onLoopback})
	if err != nil {
		t.Fatalf("the run did not start: %v", err)
	}

	select {
	case <-run.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the run did not end")
	}
	if captureStanding(t) {
		t.Error("the capture outlived the run")
	}
}

func TestARunThatExitsBeforeCapturingSaysWhyAndCapturesNothing(t *testing.T) {
	store := installedFake(t)

	_, err := store.Start(context.Background(), Invocation{Options: []string{"--fail"}, Capture: onLoopback})

	if !errors.Is(err, ErrStartFailed) || !strings.Contains(err.Error(), "error opening filter") {
		t.Fatalf("the failure reads %v", err)
	}
	if captureStanding(t) {
		t.Error("a run that never came up left its capture")
	}
}

func TestNothingStartsFromAChangedCopy(t *testing.T) {
	store := installedFake(t)
	if err := os.WriteFile(filepath.Join(store.VersionDirectory(), "lua", "zapret-lib.lua"), []byte("os.execute()"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Start(context.Background(), Invocation{Capture: onLoopback}); !errors.Is(err, ErrDigest) {
		t.Fatalf("a changed script started: %v", err)
	}
}

// holdingTheQueue is a run that binds the queue and drops root, as nfqws2 does.
var holdingTheQueue = Invocation{
	Options: []string{fmt.Sprintf("--qnum=%d", Queue), fmt.Sprintf("--uid=%d:%d", SandboxUser, SandboxUser)},
	Capture: onLoopback,
}

// serviceStore carries the store to the test binary started again as the
// service, which the test then kills as a crash would.
const serviceStore = "VERQIS_ZAPRET_SERVICE_STORE"

// servedStore is what of a store the child service starts its run from.
type servedStore struct {
	Directory, Runs string
	Source          Source
}

func TestARunADeadServiceLeftIsEndedAndTheNextStartsAsUsual(t *testing.T) {
	if encoded := os.Getenv(serviceStore); encoded != "" {
		serveUntilKilled(encoded)
		return
	}
	first := installedFake(t)
	leftover := startedByAServiceThatDies(t, first)
	t.Cleanup(func() { _ = syscall.Kill(leftover, syscall.SIGKILL) })
	if !alive(leftover) {
		t.Fatal("the run died with its service: the test proves nothing")
	}
	next := installedFake(t)
	if _, err := next.Start(context.Background(), holdingTheQueue); !errors.Is(err, ErrStartFailed) {
		t.Fatalf("a start beside the leftover reads %v: the test proves nothing", err)
	}

	if err := EndLeftover(first.Directory); err != nil {
		t.Fatalf("the leftover was not ended: %v", err)
	}

	if alive(leftover) {
		t.Error("the leftover still runs")
	}
	if _, err := os.Stat(filepath.Join(first.Directory, runRecord)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record stayed: %v", err)
	}
	run, err := next.Start(context.Background(), holdingTheQueue)
	if err != nil {
		t.Fatalf("the next run did not start: %v", err)
	}
	run.Stop()
}

// startedByAServiceThatDies starts [store]'s run in a child service, kills
// the service and answers the run's pid.
func startedByAServiceThatDies(t *testing.T, store *Store) int {
	t.Helper()
	encoded, err := json.Marshal(servedStore{Directory: store.Directory, Runs: store.Runs, Source: store.Source})
	if err != nil {
		t.Fatal(err)
	}
	service := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	service.Env = append(os.Environ(), serviceStore+"="+string(encoded))
	service.Stderr = os.Stderr
	output, err := service.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Start(); err != nil {
		t.Fatal(err)
	}
	pid := 0
	scanner := bufio.NewScanner(output)
	for pid == 0 && scanner.Scan() {
		if text, found := strings.CutPrefix(scanner.Text(), "capturing "); found {
			pid, _ = strconv.Atoi(text)
		}
	}
	_ = service.Process.Kill()
	_ = service.Wait()
	if pid == 0 {
		t.Fatal("the service did not start its run")
	}
	return pid
}

func serveUntilKilled(encoded string) {
	var served servedStore
	if err := json.Unmarshal([]byte(encoded), &served); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	store := Store{Directory: served.Directory, Runs: served.Runs, Source: served.Source}
	run, err := store.Start(context.Background(), holdingTheQueue)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("capturing %d\n", run.command.Process.Pid)
	select {}
}

// alive is whether [pid] is a process that has not ended.
func alive(pid int) bool {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	_, rest, _ := strings.Cut(string(stat), ") ")
	return !strings.HasPrefix(rest, "Z") && !strings.HasPrefix(rest, "X")
}
