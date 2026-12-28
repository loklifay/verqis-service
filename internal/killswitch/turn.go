package killswitch

import (
	"errors"
	"sync"
)

// ErrSessionGone answers a set asked for by a session that has already ended.
var ErrSessionGone = errors.New("the session has ended")

// guardTurn lets one install or release of a session's set run at a time, and an
// install only for a session still current: a late install of a session a stop
// has passed would replace the next session's set, and its release take it down.
type guardTurn struct {
	mutex sync.Mutex
}

func (t *guardTurn) install(current func() bool, install func() error) error {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	if !current() {
		return ErrSessionGone
	}
	return install()
}

func (t *guardTurn) release(release func()) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	release()
}

// releaseFor is a release a session asks for while it runs: once [current] stops
// holding, the set is the next session's and stays.
func (t *guardTurn) releaseFor(current func() bool, release func()) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	if current() {
		release()
	}
}
