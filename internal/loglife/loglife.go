// Package loglife ends the service's log when the lifetime chosen for it does,
// with the window open or not.
package loglife

import (
	"sync"
	"time"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
)

// checkEvery bounds how late a deadline is met after the wall clock moved under
// the timer, which neither a sleep nor a set clock carries along.
const checkEvery = 10 * time.Minute

type record struct {
	UntilMillis int64 `json:"untilMillis"`
	OwedMillis  int64 `json:"owedMillis,omitempty"`
}

// Keeper holds one deadline, the last one stated, and spends it on the lines
// written before it. The zero value has none and keeps it in memory alone.
type Keeper struct {
	// mutex also keeps the deadline in force and the one written down the same.
	mutex sync.Mutex
	path  string
	// until is zero for no deadline, a met one included.
	until time.Time
	// owed is the end of the lines a refused wipe left, retried by the timer alone.
	owed time.Time
	// unread is when a deadline of a previous run failed to read, zero once known.
	unread time.Time
	timer  *time.Timer
	writes jsonstore.OwedWrite

	// reread, now and store stand in for the paced retries, the clock and the ring in tests.
	reread func(read func() (done bool))
	now    func() time.Time
	store  store
}

type store interface {
	Expire(until time.Time) error
	LinesAfter(moment time.Time) []string
}

type ring struct{}

func (ring) Expire(until time.Time) error         { return logging.Expire(until) }
func (ring) LinesAfter(moment time.Time) []string { return logging.LinesAfter(moment) }

// Load reads the deadline a previous run wrote to [path] and writes there from
// now on.
func (k *Keeper) Load(path string) {
	k.mutex.Lock()
	k.path = path
	k.unread = k.clock()
	k.writes.What = "the deadline of the log"
	k.mutex.Unlock()
	const unread = "the deadline of the log could not be read, the lines before this start stay hidden"
	jsonstore.Recall(path, unread, k.reread, func(kept record) {
		k.mutex.Lock()
		defer k.mutex.Unlock()
		if k.unread.IsZero() {
			return
		}
		k.unread = time.Time{}
		k.until, k.owed = moment(kept.UntilMillis), moment(kept.OwedMillis)
		k.settle()
	})
}

// Set replaces the deadline, zero for none. One already met is spent first, so
// no later statement brings its lines back.
func (k *Keeper) Set(untilMillis int64) {
	k.mutex.Lock()
	defer k.mutex.Unlock()
	k.settle()
	until := moment(untilMillis)
	known := k.unread.IsZero()
	k.unread = time.Time{}
	if known && until.Equal(k.until) {
		return
	}
	k.until = until
	k.save()
	k.settle()
}

// Check meets a deadline the wall clock passed while no timer ran.
func (k *Keeper) Check() {
	k.mutex.Lock()
	defer k.mutex.Unlock()
	k.settle()
}

// Lines is the log without what is past its lifetime, wiped by now or not.
func (k *Keeper) Lines() []string {
	k.mutex.Lock()
	defer k.mutex.Unlock()
	if k.owed.IsZero() {
		k.settle()
	}
	return k.kept().LinesAfter(later(k.unread, k.expired()))
}

func (k *Keeper) kept() store {
	if k.store != nil {
		return k.store
	}
	return ring{}
}

// settle spends a deadline that has come and waits for one that has not.
func (k *Keeper) settle() {
	if k.timer != nil {
		k.timer.Stop()
		k.timer = nil
	}
	k.spend()
	wait := checkEvery
	if !k.until.IsZero() {
		wait = min(k.until.Sub(k.clock()), checkEvery)
	} else if k.owed.IsZero() {
		return
	}
	k.timer = time.AfterFunc(wait, k.Check)
}

func (k *Keeper) spend() {
	expired := k.expired()
	if expired.IsZero() {
		return
	}
	err := k.kept().Expire(expired)
	if k.due() {
		k.until = time.Time{}
	}
	if err != nil {
		logging.Printf("the log past its lifetime was not wiped, trying again: %v", err)
		if !expired.Equal(k.owed) {
			k.owed = expired
			k.save()
		}
		return
	}
	k.owed = time.Time{}
	k.save()
	logging.Printf("the log went past its lifetime and was wiped")
}

// expired is the last moment past its lifetime and not wiped yet, zero for none.
func (k *Keeper) expired() time.Time {
	if k.due() {
		return later(k.owed, k.until)
	}
	return k.owed
}

func (k *Keeper) due() bool {
	return !k.until.IsZero() && !k.clock().Before(k.until)
}

func later(one, other time.Time) time.Time {
	if one.After(other) {
		return one
	}
	return other
}

// save writes the deadline in force. A failed write is owed and logged by the store.
func (k *Keeper) save() {
	if k.path == "" {
		return
	}
	path, kept := k.path, record{}
	if !k.until.IsZero() {
		kept.UntilMillis = k.until.UnixMilli()
	}
	if !k.owed.IsZero() {
		kept.OwedMillis = k.owed.UnixMilli()
	}
	_ = k.writes.Put(func() error { return jsonstore.Save(path, kept) })
}

func (k *Keeper) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

func moment(millis int64) time.Time {
	if millis <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(millis)
}
