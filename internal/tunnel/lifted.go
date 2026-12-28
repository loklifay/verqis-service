package tunnel

import (
	"slices"
	"sync"

	"verqis-service/internal/killswitch"
)

// liftedMode is a kill switch mode taken off for a pause or an exhausted
// fallback and owed back. Held in memory rather than re-read from the
// best-effort store, so a restarted service finds the chosen mode.
type liftedMode struct {
	mutex      sync.Mutex
	lifted     bool
	mode       killswitch.Mode
	allowedDNS []string
}

func (l *liftedMode) lift(mode killswitch.Mode, allowedDNS []string) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.lifted = true
	l.mode = mode
	l.allowedDNS = allowedDNS
}

// forget drops the lifted mode when a new one is chosen, so the old one is not put
// back.
func (l *liftedMode) forget() {
	l.take()
}

// take answers what is owed and clears it, so it is put back at most once.
func (l *liftedMode) take() (lifted bool, mode killswitch.Mode, allowedDNS []string) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	lifted, mode, allowedDNS = l.lifted, l.mode, l.allowedDNS
	l.lifted = false
	l.mode = killswitch.Off
	l.allowedDNS = nil
	return lifted, mode, allowedDNS
}

// owes answers whether [mode] with [allowedDNS] is the very choice lifted.
func (l *liftedMode) owes(mode killswitch.Mode, allowedDNS []string) bool {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.lifted && l.mode == mode && slices.Equal(l.allowedDNS, allowedDNS)
}

func (l *liftedMode) held() bool {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.lifted
}
