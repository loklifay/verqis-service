package jsonstore

import (
	"errors"
	"io/fs"
	"sync"
	"time"

	"verqis-service/internal/logging"
)

// The change a document records is in force before it is written, and what a
// document holds is needed before anyone may restate it, so a failed write or
// read is tried again by itself rather than at a next change that may not come.
const (
	firstRetry = 5 * time.Second
	lastRetry  = 5 * time.Minute
)

// failingAfter is the failures in a row a debt takes to count as failing.
const failingAfter = 2

// Pace bounds the wait between retries, zero takes the defaults.
type Pace struct {
	First, Last time.Duration
}

// Wait is how long to wait after [failed] failures in a row.
func (p Pace) Wait(failed int) time.Duration {
	first, last := p.First, p.Last
	if first <= 0 {
		first = firstRetry
	}
	if last <= 0 {
		last = lastRetry
	}
	wait := first
	for range failed {
		wait *= 2
		if wait >= last {
			return last
		}
	}
	return wait
}

// Reread calls [read] after each wait until it answers that it is done, a
// read that got through or one that no longer matters.
func (p Pace) Reread(read func() (done bool)) {
	var again func(failed int)
	again = func(failed int) {
		time.AfterFunc(p.Wait(failed), func() {
			if !read() {
				again(failed + 1)
			}
		})
	}
	again(0)
}

// Recall hands [apply] the document a previous run wrote at [path], the zero value for
// a missing or torn one. A read that itself failed is logged as [unread] and left to
// [retry], nil for the default [Pace.Reread].
func Recall[T any](path, unread string, retry func(read func() (done bool)), apply func(T)) {
	read := func() bool {
		value, err := Read[T](path)
		if Unreadable(err) {
			logging.Printf("%s: %v", unread, err)
			return false
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			logging.Printf("%v", err)
		}
		apply(value)
		return true
	}
	if read() {
		return
	}
	if retry == nil {
		retry = Pace{}.Reread
	}
	retry(read)
}

// OwedWrite keeps one document to the last write handed to it: writes go
// down one at a time, each putting down the latest, and a failed one is owed
// until a retry or a newer write succeeds.
type OwedWrite struct {
	// What names the document in the log.
	What string
	Pace
	// OnFailing hears [OwedWrite.Failing] change, outside every lock.
	OnFailing func()

	writing sync.Mutex
	mutex   sync.Mutex
	latest  func() error
	handed  uint64
	written uint64
	failed  int
	retry   *time.Timer
}

// Put writes [write] now, or a newer one handed meanwhile, and answers the
// failure of that attempt. A failure stays owed.
func (o *OwedWrite) Put(write func() error) error {
	o.mutex.Lock()
	o.handed++
	o.latest = write
	o.mutex.Unlock()
	return o.attempt()
}

// Owed is whether the document lags behind the last write handed, one under
// way included: what it holds then is not what the service decided.
func (o *OwedWrite) Owed() bool {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	return o.handed > o.written
}

func (o *OwedWrite) attempt() error {
	o.writing.Lock()
	defer o.writing.Unlock()

	o.mutex.Lock()
	if o.written == o.handed {
		o.mutex.Unlock()
		return nil
	}
	write, revision := o.latest, o.handed
	o.mutex.Unlock()

	err := write()

	o.mutex.Lock()
	failing := o.failingLocked()
	if err == nil {
		o.written = revision
		if o.written == o.handed {
			o.failed = 0
			if o.retry != nil {
				o.retry.Stop()
				o.retry = nil
			}
		}
	} else {
		wait := o.Wait(o.failed)
		o.failed++
		logging.Printf("%s: not written down, trying again in %v: %v", o.What, wait, err)
		if o.retry != nil {
			o.retry.Stop()
		}
		o.retry = time.AfterFunc(wait, func() { _ = o.attempt() })
	}
	changed := failing != o.failingLocked()
	notify := o.OnFailing
	o.mutex.Unlock()
	if changed && notify != nil {
		notify()
	}
	return err
}

// Settle makes one more attempt now at a write still owed, for a caller that
// will not be there for the retry.
func (o *OwedWrite) Settle() error { return o.attempt() }

// Failing is a debt a retry has not settled either: one failure alone is what
// a file held for a moment by another program looks like.
func (o *OwedWrite) Failing() bool {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	return o.failingLocked()
}

func (o *OwedWrite) failingLocked() bool {
	return o.handed > o.written && o.failed >= failingAfter
}
