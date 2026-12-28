package zapret

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// readyLine is what winws2 prints once WinDivert is open and the filter holds.
const readyLine = "windivert initialized"

// readyTimeout covers loading the driver the first time.
const readyTimeout = 20 * time.Second

// start runs winws2 in a job that dies with the service.
func (s *Store) start(ctx context.Context, _ Invocation, release func()) (*Run, error) {
	command := exec.Command(filepath.Join(s.VersionDirectory(), Executable), "@"+runPrefix+optionFile)
	command.Dir = s.VersionDirectory()
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	output, input := io.Pipe()
	command.Stdout = input
	command.Stderr = input

	job, err := killingJob()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	if err := command.Start(); err != nil {
		_ = windows.CloseHandle(job)
		return nil, blockedOr(ErrStartFailed, err)
	}
	// Untied, winws2 would outlive a crashed service, still rewriting traffic.
	if err := assignToJob(job, command.Process.Pid); err != nil {
		_ = output.Close()
		_ = command.Process.Kill()
		_ = command.Wait()
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("%w: winws2 could not be tied to the service: %v", ErrStartFailed, err)
	}
	run := &Run{
		command: command,
		done:    make(chan struct{}),
		release: release,
		untie:   sync.OnceFunc(func() { _ = windows.CloseHandle(job) }),
	}
	return run.await(ctx, output, input)
}

// layRun writes a fresh run directory. Nothing of a previous run's hostlists
// may stay readable to this one.
func (s *Store) layRun(files map[string][]byte, options []byte) error {
	directory := filepath.Join(s.Directory, RunDirectory)
	if err := os.RemoveAll(directory); err != nil {
		return fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
			return fmt.Errorf("%w: %v", ErrStartFailed, err)
		}
	}
	if err := os.WriteFile(filepath.Join(directory, optionFile), options, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	return nil
}

func killingJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// assignToJob is replaced by a test that needs the tie to fail.
var assignToJob = assign

// assign runs after the start: winws2 starts no children, so nothing escapes
// the job in between, and it nests a job of its own inside this one.
func assign(job windows.Handle, pid int) error {
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	return windows.AssignProcessToJobObject(job, process)
}
