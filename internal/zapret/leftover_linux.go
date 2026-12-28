package zapret

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"verqis-service/internal/logging"
)

// runRecord names the running process in the component's directory. nfqws2
// drops root, and the kernel clears the parent-death signal with it, so a
// service that dies leaves the run holding the queue for the next one to end.
const runRecord = "running"

const leftoverEndTimeout = 5 * time.Second

var errProcessGone = errors.New("the process has ended")

// processIdentity tells a process from a later one given the same pid.
type processIdentity struct {
	PID int `json:"pid"`
	// Start is the start time in clock ticks since boot, from /proc/<pid>/stat.
	Start uint64 `json:"start"`
	// Image is empty where /proc/<pid>/exe could not be read.
	Image string `json:"image,omitempty"`
}

func (p processIdentity) same(other processIdentity) bool {
	if p.PID != other.PID || p.Start != other.Start {
		return false
	}
	return p.Image == "" || other.Image == "" || p.Image == other.Image
}

func identityOf(pid int) (processIdentity, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if errors.Is(err, fs.ErrNotExist) {
		return processIdentity{}, errProcessGone
	}
	if err != nil {
		return processIdentity{}, err
	}
	// The name in parentheses may hold anything, a space or a parenthesis too.
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return processIdentity{}, fmt.Errorf("/proc/%d/stat reads %q", pid, stat)
	}
	// From the state, the third field, on: the start time is the twenty-second.
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 20 {
		return processIdentity{}, fmt.Errorf("/proc/%d/stat reads %q", pid, stat)
	}
	if fields[0] == "Z" || fields[0] == "X" {
		return processIdentity{}, errProcessGone
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return processIdentity{}, fmt.Errorf("/proc/%d/stat: %w", pid, err)
	}
	image, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return processIdentity{PID: pid, Start: start, Image: strings.TrimSuffix(image, " (deleted)")}, nil
}

// recordRun keeps who [pid] is until the run ends.
func (s *Store) recordRun(pid int) error {
	identity, err := identityOf(pid)
	if err != nil {
		return err
	}
	content, err := json.Marshal(identity)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.Directory, runRecord), content, 0o600)
}

func (s *Store) forgetRun() {
	if err := os.Remove(filepath.Join(s.Directory, runRecord)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		logging.Printf("dpi engine: the record of an ended run stays: %v", err)
	}
}

// EndLeftover ends the run a service that died left in [directory], if the
// process is still the one recorded: by now its pid may be anyone's.
func EndLeftover(directory string) error {
	path := filepath.Join(directory, runRecord)
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var recorded processIdentity
	if err := json.Unmarshal(content, &recorded); err != nil || recorded.PID <= 0 {
		_ = os.Remove(path)
		return fmt.Errorf("the run record reads %q", content)
	}
	if err := endIfSame(recorded); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func endIfSame(recorded processIdentity) error {
	current, err := identityOf(recorded.PID)
	if errors.Is(err, errProcessGone) {
		return nil
	}
	if err != nil {
		return err
	}
	if !current.same(recorded) {
		return nil
	}
	if err := syscall.Kill(recorded.PID, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	logging.Printf("dpi engine: ended the %s an earlier service left, pid %d", Program, recorded.PID)
	for deadline := time.Now().Add(leftoverEndTimeout); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		current, err := identityOf(recorded.PID)
		if errors.Is(err, errProcessGone) || err == nil && !current.same(recorded) {
			return nil
		}
	}
	return fmt.Errorf("pid %d did not end in %v", recorded.PID, leftoverEndTimeout)
}
