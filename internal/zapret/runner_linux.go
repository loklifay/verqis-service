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

	"verqis-service/internal/logging"
)

// readyLine is what nfqws2 prints once it reads its queue.
const readyLine = "setting copy_packet mode"

const readyTimeout = 10 * time.Second

// RunRoot sits on tmpfs beside the service's socket: what nfqws2 reads after
// it drops root must be the sandbox user's, below directories it may enter,
// and the data root is closed to it.
const RunRoot = "/run/verqis/zapret2"

// runCopies are the release's files a run reads by name, copied from the
// version just verified: Lua runs only without root.
var runCopies = []string{
	"lua/zapret-lib.lua",
	"lua/zapret-antidpi.lua",
	"lua/zapret-auto.lua",
	"files/quic_initial_www_google_com.bin",
}

func (s *Store) runDirectory() string {
	if s.Runs != "" {
		return s.Runs
	}
	return RunRoot
}

// start runs nfqws2 with the run directory as its own and the capture laid
// for it. The kernel kills it with the service until it drops root, and the
// record of it covers the rest.
func (s *Store) start(ctx context.Context, invocation Invocation, release func()) (*Run, error) {
	if err := layCapture(invocation.Capture); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStartFailed, err)
	}
	untie := sync.OnceFunc(func() {
		if err := SweepCapture(); err != nil {
			logging.Printf("dpi engine: the capture stayed: %v", err)
		}
	})

	command := exec.Command(filepath.Join(s.VersionDirectory(), Executable), "@"+optionFile)
	command.Dir = s.runDirectory()
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	output, input := io.Pipe()
	command.Stdout = input
	command.Stderr = input
	if err := command.Start(); err != nil {
		untie()
		return nil, fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	if err := s.recordRun(command.Process.Pid); err != nil {
		logging.Printf("dpi engine: a service that dies now leaves %s running: %v", Program, err)
	}
	run := &Run{command: command, done: make(chan struct{}), release: release, untie: sync.OnceFunc(func() {
		s.forgetRun()
		untie()
	})}
	return run.await(ctx, output, input)
}

// layRun writes a fresh run directory and gives it to the sandbox user.
// Nothing of a previous run's hostlists may stay readable to this one.
func (s *Store) layRun(files map[string][]byte, options []byte) error {
	directory := s.runDirectory()
	if err := os.RemoveAll(directory); err != nil {
		return fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	if err := os.MkdirAll(filepath.Dir(directory), 0o755); err != nil {
		return fmt.Errorf("%w: %v", ErrStartFailed, err)
	}
	contents := make(map[string][]byte, len(files)+len(runCopies)+1)
	for name, content := range files {
		contents[name] = content
	}
	for _, name := range runCopies {
		content, err := os.ReadFile(filepath.Join(s.VersionDirectory(), filepath.FromSlash(name)))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStartFailed, err)
		}
		contents[name] = content
	}
	contents[optionFile] = options
	for name, content := range contents {
		path := filepath.Join(directory, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("%w: %v", ErrStartFailed, err)
		}
		if err := os.WriteFile(path, content, 0o400); err != nil {
			return fmt.Errorf("%w: %v", ErrStartFailed, err)
		}
	}
	return filepath.WalkDir(directory, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := os.Lchown(path, SandboxUser, SandboxUser); err != nil {
			return fmt.Errorf("%w: %v", ErrStartFailed, err)
		}
		return nil
	})
}
