package route

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"verqis-service/internal/logging"
)

// A file the service wrote is watched while a session holds it. NetworkManager or a DHCP client
// renewing a lease writes the network's resolvers back mid-session, and names then leave past the
// tunnel or, under the strict kill switch, go nowhere.
var (
	watchMutex sync.Mutex
	// watcher is the watch standing, or the timer of its next attempt.
	watcher *resolvWatcher
	// watchWait grows while registration keeps failing.
	watchWait time.Duration
)

type resolvWatcher struct{ stop func() }

// fileTurn puts the watcher's writes in line with the session's, as a reclaim decided before the session ended would land after its restore.
var fileTurn sync.Mutex

const (
	// reclaimDelay lets a writer that truncates and then writes finish first.
	reclaimDelay = 150 * time.Millisecond

	firstWatchRetry = time.Second
	lastWatchRetry  = time.Minute
)

// addWatch is a variable so a test can refuse a registration.
var addWatch = unix.InotifyAddWatch

func watchResolvConf() {
	watchMutex.Lock()
	defer watchMutex.Unlock()
	if watcher == nil {
		watchLocked()
	}
}

func watchLocked() {
	stop, err := startWatching()
	if err == nil {
		watchWait = 0
		watcher = &resolvWatcher{stop: stop}
		return
	}
	watchWait = min(max(2*watchWait, firstWatchRetry), lastWatchRetry)
	logging.Printf("resolv.conf goes unwatched, again in %v: %v", watchWait, err)
	retry := &resolvWatcher{}
	timer := time.AfterFunc(watchWait, func() {
		watchMutex.Lock()
		defer watchMutex.Unlock()
		if watcher == retry {
			watchLocked()
		}
	})
	retry.stop = func() { timer.Stop() }
	watcher = retry
}

// startWatching registers before it looks: a write between the session's own
// and the registration has no event to tell of it.
func startWatching() (func(), error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	directory, name := filepath.Dir(ResolvConf), filepath.Base(ResolvConf)
	mask := uint32(unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_DELETE)
	if _, err := addWatch(fd, directory, mask); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	// Nonblocking, so the runtime poller owns it and Close ends a pending Read.
	events := os.NewFile(uintptr(fd), "inotify")
	done := make(chan struct{})
	reclaim := &debounced{}
	go func() {
		defer close(done)
		readEvents(events, name, reclaim)
	}()
	reclaim.after(reclaimDelay, reclaimResolvConf)
	return func() {
		_ = events.Close()
		<-done
		reclaim.stop()
	}, nil
}

func stopWatchingResolvConf() {
	watchMutex.Lock()
	stopping := watcher
	watcher = nil
	watchWait = 0
	watchMutex.Unlock()
	if stopping != nil {
		stopping.stop()
	}
}

func readEvents(events *os.File, name string, reclaim *debounced) {
	buffer := make([]byte, 64*(unix.SizeofInotifyEvent+unix.NAME_MAX+1))
	for {
		read, err := events.Read(buffer)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				logging.Printf("resolv.conf stopped being watched: %v", err)
			}
			return
		}
		for offset := 0; offset+unix.SizeofInotifyEvent <= read; {
			event := (*unix.InotifyEvent)(unsafe.Pointer(&buffer[offset]))
			start := offset + unix.SizeofInotifyEvent
			end := start + int(event.Len)
			if end > read {
				break
			}
			// An overflow names no file: the lost events may have been its.
			if event.Mask&unix.IN_Q_OVERFLOW != 0 || eventName(buffer[start:end]) == name {
				reclaim.after(reclaimDelay, reclaimResolvConf)
			}
			offset = end
		}
	}
}

// eventName drops the NUL padding the kernel aligns a name with.
func eventName(raw []byte) string {
	for index, b := range raw {
		if b == 0 {
			return string(raw[:index])
		}
	}
	return string(raw)
}

// reclaimWrite is a variable so a test can hold a reclaim between its decision
// and its write.
var reclaimWrite = replaceResolvConfLocked

// saveRewritten is a variable so a test can refuse to keep a rewritten file.
var saveRewritten = saveResolvConf

// reclaimResolvConf writes the session's servers back over a file someone else wrote, keeping
// theirs as what comes back when the session ends, as the copy from the start may name a resolver
// of a lease since gone. One it could not keep is left alone, or the end of the session would bring back that copy.
func reclaimResolvConf() {
	fileTurn.Lock()
	defer fileTurn.Unlock()
	ours := writtenServers()
	if !fileHeld() || len(ours) == 0 || slices.Equal(nameserversIn(ResolvConf), ours) {
		return
	}
	if err := saveRewritten(); err != nil {
		logging.Printf("resolv.conf was rewritten under the session and stays, as it was not kept: %v", err)
		return
	}
	logging.Printf("resolv.conf was rewritten under the session; the tunnel's servers go back")
	if err := reclaimWrite(ours); err != nil {
		logging.Printf("the tunnel's servers did not go back into resolv.conf: %v", err)
	}
}

// written is what the service last put in the file: while a session moves to
// the other engine two interfaces hold it, and only the later one is there.
var written struct {
	sync.Mutex
	servers []netip.Addr
}

func noteWritten(servers []netip.Addr) {
	written.Lock()
	written.servers = slices.Clone(servers)
	written.Unlock()
}

func writtenServers() []netip.Addr {
	written.Lock()
	defer written.Unlock()
	return slices.Clone(written.servers)
}

// debounced runs a function once a burst of calls has gone quiet.
type debounced struct {
	mutex sync.Mutex
	timer *time.Timer
}

func (d *debounced) after(delay time.Duration, run func()) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.timer != nil {
		d.timer.Stop()
	}
	d.timer = time.AfterFunc(delay, run)
}

func (d *debounced) stop() {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.timer != nil {
		d.timer.Stop()
	}
}
