package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"verqis-service/internal/rpc"
	"verqis-service/internal/update"
	"verqis-service/internal/within"
)

func TestAnInstallWhileAnotherRunsIsRefusedAsBusy(t *testing.T) {
	installing.Lock()
	t.Cleanup(installing.Unlock)
	server := rpc.NewServer()
	registerUpdate(server)

	client, service := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go server.Serve(service)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	_, _ = io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"`+rpc.MethodUpdateInstall+`","params":{}}`+"\n")

	line, err := bufio.NewReader(client).ReadBytes('\n')
	if err != nil {
		t.Fatalf("nothing came back: %v", err)
	}
	var response rpc.Response
	if err = json.Unmarshal(line, &response); err != nil {
		t.Fatalf("unreadable answer %q: %v", line, err)
	}
	if response.Error == nil || response.Error.Code != rpc.CodeUpdate ||
		response.Error.Data == nil || response.Error.Data.Reason != "busy" {
		t.Errorf("error = %+v, want the update refused as busy", response.Error)
	}
}

func TestAnInstallWhoseInstallerStillRunsKeepsTheNextOneOut(t *testing.T) {
	ended := make(chan error, 1)
	started := func() (underWay, error) {
		return underWay{version: update.Version{2026, 11, 14, 1}, ended: ended, refused: func() {}}, nil
	}
	if _, err := holdInstalling(started); err != nil {
		t.Fatalf("the first install was refused: %v", err)
	}

	if _, err := holdInstalling(started); !errors.Is(err, errInstalling) {
		t.Errorf("a second install went ahead of a running installer: %v", err)
	}

	ended <- errors.New("exit status 1602")
	deadline := time.Now().Add(5 * time.Second)
	for !installing.TryLock() {
		if time.Now().After(deadline) {
			t.Fatal("an installer that ended kept every later install out")
		}
		time.Sleep(10 * time.Millisecond)
	}
	installing.Unlock()
}

func TestAnInstallThatFailedLetsTheNextOneIn(t *testing.T) {
	failed := func() (underWay, error) { return underWay{}, update.ErrDigest }
	if _, err := holdInstalling(failed); !errors.Is(err, update.ErrDigest) {
		t.Fatalf("the failure read %v", err)
	}

	if !installing.TryLock() {
		t.Fatal("a failed install kept the next one out")
	}
	installing.Unlock()
}

func TestAnInstallerThatEndedBeforeStoppingTheServiceHasTheWindowBack(t *testing.T) {
	ended := make(chan error, 1)
	refused := make(chan struct{})
	if _, err := holdInstalling(func() (underWay, error) {
		return underWay{version: update.Version{2026, 11, 14, 1}, ended: ended, refused: func() { close(refused) }}, nil
	}); err != nil {
		t.Fatalf("the install was refused: %v", err)
	}

	ended <- errors.New("exit status 1618")
	select {
	case <-refused:
	case <-time.After(5 * time.Second):
		t.Fatal("an installer that ended here left the window closed")
	}
	if !installing.TryLock() {
		t.Fatal("the window was raised while the next install was still kept out")
	}
	installing.Unlock()
}

func TestTheAskingWindowCountsAsClosedOnlyOnceItsProcessEnded(t *testing.T) {
	held := func(id int) askerProcess {
		handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(id))
		if err != nil {
			t.Fatal(err)
		}
		return askerProcess{handle: handle}
	}

	if held(os.Getpid()).wait(time.Now().Add(50 * time.Millisecond)) {
		t.Error("a process still running counted as closed")
	}

	child := exec.Command(os.Args[0], "-test.run=^$")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	ending := held(child.Process.Pid)
	unwaitable, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	if !ending.wait(time.Now().Add(5 * time.Second)) {
		t.Error("a process that ended still counted as open")
	}

	if (askerProcess{handle: unwaitable}).wait(time.Now().Add(5 * time.Second)) {
		t.Error("a process that could not be waited for counted as closed")
	}
}

func TestAnAskingWindowWhoseProcessCannotBeHeldCountsAsClosedOnceItsConnectionEnds(t *testing.T) {
	connected := make(chan struct{})
	if closedWith(&bytes.Buffer{}, connected).wait(time.Now().Add(50 * time.Millisecond)) {
		t.Error("a window still connected counted as closed")
	}

	disconnected := make(chan struct{})
	asker := closedWith(&bytes.Buffer{}, disconnected)
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(disconnected)
	}()
	if !asker.wait(time.Now().Add(5 * time.Second)) {
		t.Error("a window whose connection ended still counted as open")
	}
}

// holdMutex owns [name] on a thread of its own until [release] closes, and
// keeps it open until [closed] does.
func holdMutex(t *testing.T, name string, release, closed <-chan struct{}) {
	t.Helper()
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	owned := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		mutex, err := windows.CreateMutex(nil, true, name16)
		owned <- err
		if err != nil {
			return
		}
		defer windows.CloseHandle(mutex)
		<-release
		_ = windows.ReleaseMutex(mutex)
		<-closed
	}()
	if err := within.Receive(t, owned, "the mutex being taken"); err != nil {
		t.Fatal(err)
	}
}

func TestTheInstallerIsOverOnceItsMutexIsLetGo(t *testing.T) {
	name := fmt.Sprintf(`Local\verqis-test-%d`, os.Getpid())
	if released, err := mutexReleased(name, time.Now()); !released || err != nil {
		t.Errorf("a mutex nobody holds answered %v, %v", released, err)
	}

	release, closed := make(chan struct{}), make(chan struct{})
	defer close(closed)
	holdMutex(t, name, release, closed)
	if released, err := mutexReleased(name, time.Now().Add(50*time.Millisecond)); released || err != nil {
		t.Errorf("a mutex still held answered %v, %v", released, err)
	}

	go func() {
		time.Sleep(50 * time.Millisecond)
		close(release)
	}()
	if released, err := mutexReleased(name, time.Now().Add(5*time.Second)); !released || err != nil {
		t.Fatalf("a mutex let go answered %v, %v", released, err)
	}

	taken := make(chan uint32, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		name16, _ := windows.UTF16PtrFromString(name)
		mutex, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name16)
		if err != nil {
			taken <- windows.WAIT_FAILED
			return
		}
		defer windows.CloseHandle(mutex)
		event, _ := windows.WaitForSingleObject(mutex, 0)
		_ = windows.ReleaseMutex(mutex)
		taken <- event
	}()
	if event := within.Receive(t, taken, "the mutex being opened"); event != windows.WAIT_OBJECT_0 {
		t.Errorf("the next install found the mutex in state %#x, want it free", event)
	}
}
