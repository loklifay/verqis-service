package apptraffic

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
)

// linuxProcess has nothing to hold open: a reused id shows as another start
// time in /proc, and an exec as another image.
type linuxProcess struct {
	id        string
	path      string
	started   string
	sandboxed bool
}

func openProcess(id uint32) (process, error) {
	name := strconv.FormatUint(uint64(id), 10)
	path, err := image(name)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return nil, errDenied
	case err != nil:
		// A kernel thread is there without an image.
		if _, missing := os.Lstat("/proc/" + name); missing != nil {
			return nil, missing
		}
		return nil, errNoImage
	}
	started, ok := startTime(name)
	if !ok {
		return nil, fs.ErrNotExist
	}
	return &linuxProcess{
		id:        name,
		path:      path,
		started:   started,
		sandboxed: sandboxed(name, path),
	}, nil
}

// image survives the file being replaced on disk, as an update does.
func image(id string) (string, error) {
	path, err := os.Readlink("/proc/" + id + "/exe")
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(path, " (deleted)"), nil
}

func (p *linuxProcess) Path() string { return p.path }

func (p *linuxProcess) Sandboxed() bool { return p.sandboxed }

func (p *linuxProcess) Exited() bool {
	started, ok := startTime(p.id)
	if !ok || started != p.started {
		return true
	}
	path, err := image(p.id)
	return err != nil || path != p.path
}

// Zero: the trace stamps no bytes with a time.
func (p *linuxProcess) Started() time.Time { return time.Time{} }

func (p *linuxProcess) Ended() time.Time { return time.Time{} }

func (p *linuxProcess) Close() {}

func startTime(id string) (string, bool) {
	stat, err := os.ReadFile("/proc/" + id + "/stat")
	if err != nil {
		return "", false
	}
	return startField(stat)
}

// startField is field 22 of a /proc/<pid>/stat, counted after the command
// name, which may hold spaces and parentheses itself. Every live process is
// read at each snapshot, so only that field becomes a string.
func startField(stat []byte) (string, bool) {
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return "", false
	}
	rest := stat[end+1:]
	// State is field 3, the first after the name.
	for field := 3; ; field++ {
		rest = bytes.TrimLeft(rest, " \n")
		if len(rest) == 0 {
			return "", false
		}
		length := bytes.IndexAny(rest, " \n")
		if length < 0 {
			length = len(rest)
		}
		if field == 22 {
			return string(rest[:length]), true
		}
		rest = rest[length:]
	}
}

// sandboxed: systemd names the scope of a Flatpak app `app-flatpak-<name>` and of a
// Snap `snap.<name>`, and a Snap also runs from /snap.
func sandboxed(id, path string) bool {
	if strings.HasPrefix(path, "/snap/") {
		return true
	}
	cgroup, err := os.ReadFile("/proc/" + id + "/cgroup")
	if err != nil {
		return false
	}
	text := string(cgroup)
	return strings.Contains(text, "/app-flatpak-") || strings.Contains(text, "/snap.")
}
