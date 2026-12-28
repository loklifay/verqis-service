package wfp

import (
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const subscriptionNotifyOnDelete = 0x00000002

var (
	procFilterSubscribe   = modfwpuclnt.NewProc("FwpmFilterSubscribeChanges0")
	procFilterUnsubscribe = modfwpuclnt.NewProc("FwpmFilterUnsubscribeChanges0")
)

type filterSubscription0 struct {
	enumTemplate *filterEnumTemplate0
	flags        uint32
	sessionKey   windows.GUID
}

// One callback for the process: every [windows.NewCallback] stays allocated
// for good, and a watch is raised again on every poll. The context names the
// watch in [watches].
var (
	watchMutex   sync.Mutex
	watches      = map[uintptr]func(){}
	nextWatch    uintptr
	filterChange = sync.OnceValue(func() uintptr {
		return windows.NewCallback(func(context, _ uintptr) uintptr {
			watchMutex.Lock()
			changed := watches[context]
			watchMutex.Unlock()
			if changed != nil {
				changed()
			}
			return 0
		})
	})
)

// Watch is a subscription to filters deleted from the engine. It runs on a
// session of its own, so the deletions of every other session reach it, this
// service's included.
type Watch struct {
	engine *Engine
	handle uintptr
	id     uintptr
}

// WatchDeletions calls [changed] on an RPC thread for each filter any other
// session deletes, and it must not block. A BFE restart ends the subscription
// silently, so a caller renews it periodically.
func WatchDeletions(name, description string, changed func()) (*Watch, error) {
	engine, err := Open(name, description, false)
	if err != nil {
		return nil, err
	}

	watchMutex.Lock()
	nextWatch++
	id := nextWatch
	watches[id] = changed
	watchMutex.Unlock()

	// No template: only deletions are subscribed to.
	subscription := filterSubscription0{flags: subscriptionNotifyOnDelete}
	var handle uintptr
	code := call(procFilterSubscribe, engine.handle,
		uintptr(unsafe.Pointer(&subscription)), filterChange(), id, uintptr(unsafe.Pointer(&handle)))
	runtime.KeepAlive(subscription)
	if code != 0 {
		forget(id)
		engine.Close()
		return nil, fmt.Errorf("FwpmFilterSubscribeChanges0: %w", windows.Errno(code))
	}
	return &Watch{engine: engine, handle: handle, id: id}, nil
}

// Close ends the subscription. No callback call follows it.
func (w *Watch) Close() {
	if w == nil || w.engine == nil {
		return
	}
	call(procFilterUnsubscribe, w.engine.handle, w.handle)
	forget(w.id)
	w.engine.Close()
	w.engine = nil
}

func forget(id uintptr) {
	watchMutex.Lock()
	delete(watches, id)
	watchMutex.Unlock()
}
