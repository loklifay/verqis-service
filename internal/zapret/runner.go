package zapret

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"verqis-service/internal/logging"
)

var (
	ErrNotInstalled = errors.New("the component is not installed")
	ErrStartFailed  = errors.New(Program + " did not start capturing")
)

// linesKept bounds what one run adds to the ring log.
const linesKept = 40

// Run is one process of the program, tied to the service: an orphan would go
// on rewriting handshakes with no session behind it.
type Run struct {
	command *exec.Cmd
	done    chan struct{}

	stopping sync.Once

	// untie runs on every way out, Stop or an exit of the program's own.
	untie func()

	// release frees the store's slot before done closes.
	release func()

	mutex sync.Mutex
	err   error
	tail  []string
}

// Start verifies the component, lays down the run's files and waits until the
// program captures, or [ctx] ends, which kills the run. One run at a time, as a
// second would rewrite the first's files.
func (s *Store) Start(ctx context.Context, invocation Invocation) (*Run, error) {
	if !s.slot.TryLock() {
		return nil, ErrRunBusy
	}
	release := sync.OnceFunc(s.slot.Unlock)
	run, err := s.launch(ctx, invocation, release)
	if err != nil {
		release()
		return nil, err
	}
	return run, nil
}

func (s *Store) launch(ctx context.Context, invocation Invocation, release func()) (*Run, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.Holding() == HoldingAbsent {
		return nil, ErrNotInstalled
	}
	if err := s.Verify(); err != nil {
		return nil, err
	}
	options, err := invocation.OptionFile()
	if err != nil {
		return nil, err
	}
	if err := s.layRun(invocation.Files, options); err != nil {
		return nil, err
	}
	return s.start(ctx, invocation, release)
}

// await follows the run until it captures, ends, times out or [ctx] ends.
func (r *Run) await(ctx context.Context, output *io.PipeReader, input *io.PipeWriter) (*Run, error) {
	ready := make(chan struct{})
	go r.read(output, ready)
	go func() {
		err := r.command.Wait()
		_ = input.Close()
		r.finish(err)
	}()

	select {
	case <-ready:
		return r, nil
	case <-r.done:
		r.Stop()
		return nil, fmt.Errorf("%w: %s", ErrStartFailed, r.lastLine())
	case <-time.After(readyTimeout):
		r.Stop()
		return nil, fmt.Errorf("%w: no capture after %v", ErrStartFailed, readyTimeout)
	case <-ctx.Done():
		r.Stop()
		return nil, ctx.Err()
	}
}

func (r *Run) Stop() {
	r.stopping.Do(func() {
		_ = r.command.Process.Kill()
		<-r.done
	})
}

// Done closes when the process has ended, by Stop or by itself.
func (r *Run) Done() <-chan struct{} { return r.done }

// Err is why the process ended, with the last line it wrote.
func (r *Run) Err() error {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return r.err
}

func (r *Run) finish(err error) {
	r.mutex.Lock()
	if err == nil {
		err = errors.New("exited")
	}
	r.err = fmt.Errorf("%w: %s", err, r.lastLineLocked())
	r.mutex.Unlock()
	r.untie()
	r.release()
	close(r.done)
}

func (r *Run) read(output io.Reader, ready chan<- struct{}) {
	// An unread pipe would block the program's next write and the traffic behind it.
	defer func() { _, _ = io.Copy(io.Discard, output) }()
	defer logging.Recover("reading " + Program)
	scanner := bufio.NewScanner(output)
	signalled := false
	written := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		r.mutex.Lock()
		if len(r.tail) == linesKept {
			r.tail = r.tail[1:]
		}
		r.tail = append(r.tail, line)
		r.mutex.Unlock()
		if written < linesKept {
			logging.Printf("dpi engine: %s", line)
			written++
		}
		if !signalled && strings.Contains(line, readyLine) {
			signalled = true
			close(ready)
		}
	}
}

func (r *Run) lastLine() string {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return r.lastLineLocked()
}

func (r *Run) lastLineLocked() string {
	if len(r.tail) == 0 {
		return "no output"
	}
	return r.tail[len(r.tail)-1]
}
