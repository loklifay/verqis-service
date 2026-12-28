package killswitch

import (
	"errors"
	"sync"
	"time"

	"verqis-service/internal/guestfw"
	"verqis-service/internal/logging"
)

// guestWall closes the network to the guests of Hyper-V while the whole machine is closed: their
// traffic never reaches the filters. The rules outlive the process, so it is one per machine.
type guestWall struct {
	mutex sync.Mutex
	// close and open are the firewall's, replaceable in tests.
	close, open func() error

	wanted bool
	// asked is whether anything has decided about the guests in this run.
	asked bool
	// known is whether standing is what the firewall holds, false until the first answer.
	known    bool
	standing bool

	// settled is closed once the worker is done, nil with none at work.
	settled chan struct{}
	retry   setRetry
}

var machineGuests = guestWall{close: guestfw.Close, open: guestfw.Open}

// closesGuests answers whether [plan] leaves the machine no way out at all.
func (p Plan) closesGuests() bool {
	return p.Blocking && p.TunnelLUID == 0 && p.JoiningLUID == 0 && len(p.Chosen) == 0
}

// want has the guests closed or let out in the background: WMI may take its time, and the
// filters of the machine do not wait for it.
func (w *guestWall) want(closed bool) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.asked = true
	w.wanted = closed
	w.workLocked()
}

// sweep takes out what an earlier run left, unless this one has already decided.
func (w *guestWall) sweep() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if !w.asked {
		w.workLocked()
	}
}

func (w *guestWall) workLocked() {
	if w.settled != nil || w.known && w.standing == w.wanted {
		return
	}
	w.settled = make(chan struct{})
	go w.work(w.settled)
}

func (w *guestWall) work(settled chan struct{}) {
	defer logging.Recover("closing the guests of the machine")
	defer close(settled)
	for {
		w.mutex.Lock()
		goal := w.wanted
		if w.known && w.standing == goal {
			w.settled = nil
			w.mutex.Unlock()
			return
		}
		w.mutex.Unlock()

		apply := w.open
		if goal {
			apply = w.close
		}
		err := apply()

		w.mutex.Lock()
		if err != nil && !errors.Is(err, guestfw.ErrUnsupported) {
			w.known = false
			w.settled = nil
			wait := w.retry.after(&w.mutex, w.workLocked)
			w.mutex.Unlock()
			logging.Printf("kill switch: the guests of Hyper-V are not where they should be, trying again in %v: %v", wait, err)
			return
		}
		was := w.known && w.standing
		w.known, w.standing = true, goal
		w.retry.Settled()
		w.mutex.Unlock()
		switch {
		case err != nil && goal:
			logging.Printf("kill switch: the guests of Hyper-V stay open: %v", err)
		case goal:
			logging.Printf("kill switch: the guests of Hyper-V are closed off as well")
		case was:
			logging.Printf("kill switch: the guests of Hyper-V are let out again")
		}
	}
}

// settle waits for the work under way, as the process is about to go.
func (w *guestWall) settle(limit time.Duration) {
	w.mutex.Lock()
	settled := w.settled
	w.mutex.Unlock()
	if settled == nil {
		return
	}
	select {
	case <-settled:
	case <-time.After(limit):
		logging.Printf("kill switch: the firewall of the guests did not answer in %v", limit)
	}
}

// guestsLimit is how long a stop waits for the guests' firewall.
const guestsLimit = 3 * time.Second

// SettleGuests waits out a change of the guests' rules before the process ends.
func SettleGuests() { machineGuests.settle(guestsLimit) }

// SweepGuests lets out the guests an earlier run left closed, unless the mode restored closes them.
func SweepGuests() { machineGuests.sweep() }

// OpenGuests lets them out at once, for a command that ends right after.
func OpenGuests() error { return guestfw.Open() }
