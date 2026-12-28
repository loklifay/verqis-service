package splittunnel

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"verqis-service/internal/logging"
)

// execWatcher hears every program started from the file systems the chosen
// programs live on. A file system mark outlives a package update, and unlike a
// mount mark it hears the mounts outside the service's own namespace.
type execWatcher struct {
	file *os.File

	// descriptor is kept apart: File.Fd would put the file back into blocking mode.
	descriptor int

	// marked holds, by device, the directory each file system was marked by.
	marked map[uint64]string
}

// fanotify_event_metadata: event_len, vers, reserved, metadata_len, mask, fd, pid.
const (
	eventHeader = 24
	eventMask   = 8
	eventFd     = 16
	eventPid    = 20
)

// execEvents is what a watcher hears. [missed] follows a full queue that dropped
// starts, [ended] a failed read, after which the watcher hears nothing more.
type execEvents struct {
	started func(pid int, path string)
	missed  func()
	ended   func(watcher *execWatcher, err error)
}

// watchExecs calls [started] with each process that starts a program, while the
// program's path is still the one it was started by. A socket opened before the
// move keeps its way out.
func watchExecs(events execEvents) (*execWatcher, error) {
	descriptor, err := unix.FanotifyInit(
		unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC,
	)
	if err != nil {
		return nil, err
	}
	// Nonblocking under the runtime's poller, so Close ends a pending Read.
	watcher := &execWatcher{
		file:       os.NewFile(uintptr(descriptor), "fanotify"),
		descriptor: descriptor,
		marked:     map[uint64]string{},
	}
	go watcher.read(events)
	return watcher, nil
}

// watch adds the file system [directory] lives on, once per file system.
func (w *execWatcher) watch(directory string) error {
	var stat unix.Stat_t
	if err := unix.Stat(directory, &stat); err != nil {
		return err
	}
	if _, ok := w.marked[stat.Dev]; ok {
		return nil
	}
	if err := unix.FanotifyMark(w.descriptor, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM,
		unix.FAN_OPEN_EXEC, unix.AT_FDCWD, directory); err != nil {
		return err
	}
	w.marked[stat.Dev] = directory
	return nil
}

// retain stops watching the file systems none of [directories] lives on.
// One whose directory is gone stays marked until the watcher closes.
func (w *execWatcher) retain(directories []string) {
	wanted := map[uint64]bool{}
	for _, directory := range directories {
		var stat unix.Stat_t
		if unix.Stat(directory, &stat) == nil {
			wanted[stat.Dev] = true
		}
	}
	for device, directory := range w.marked {
		if wanted[device] {
			continue
		}
		if err := unix.FanotifyMark(w.descriptor, unix.FAN_MARK_REMOVE|unix.FAN_MARK_FILESYSTEM,
			unix.FAN_OPEN_EXEC, unix.AT_FDCWD, directory); err != nil {
			logging.Printf("split tunnel: a file system no list names is still watched: %v", err)
			continue
		}
		delete(w.marked, device)
	}
}

func (w *execWatcher) close() { _ = w.file.Close() }

func (w *execWatcher) read(events execEvents) {
	defer logging.Recover("watching programs start")
	buffer := make([]byte, 64*eventHeader)
	for {
		read, err := w.file.Read(buffer)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				logging.Printf("split tunnel: programs are no longer watched: %v", err)
				events.ended(w, err)
			}
			return
		}
		dispatch(buffer[:read], events)
	}
}

func dispatch(buffer []byte, events execEvents) {
	for offset := 0; offset+eventHeader <= len(buffer); {
		length := int(binary.NativeEndian.Uint32(buffer[offset:]))
		if length < eventHeader {
			break
		}
		mask := binary.NativeEndian.Uint64(buffer[offset+eventMask:])
		descriptor := int(int32(binary.NativeEndian.Uint32(buffer[offset+eventFd:])))
		pid := int(int32(binary.NativeEndian.Uint32(buffer[offset+eventPid:])))
		switch {
		case descriptor >= 0:
			path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(descriptor))
			unix.Close(descriptor)
			if err == nil {
				events.started(pid, path)
			}
		case mask&unix.FAN_Q_OVERFLOW != 0:
			events.missed()
		}
		offset += length
	}
}
