// Package retry paces the attempts at what would not go through: one waits at a
// time, each twice as long as the one before. [Insist] is for a change that no
// later attempt would make.
package retry

import "time"

// Paced is guarded by its owner's lock, which every method is called under.
type Paced struct {
	// Schedule runs [again] after [wait], nil is a timer.
	Schedule func(wait time.Duration, again func())

	pending bool
	wait    time.Duration
}

// After has [again] run once the next wait within [first] and [last] is over, and
// answers that wait, zero with an attempt already waiting. [again] calls [Paced.Started].
func (p *Paced) After(first, last time.Duration, again func()) time.Duration {
	if p.pending {
		return 0
	}
	p.pending = true
	p.wait = min(max(2*p.wait, first), last)
	schedule := p.Schedule
	if schedule == nil {
		schedule = func(wait time.Duration, again func()) { time.AfterFunc(wait, again) }
	}
	schedule(p.wait, again)
	return p.wait
}

// Started lets the next attempt be asked for, as the one that waited runs.
func (p *Paced) Started() { p.pending = false }

// Settled has the next attempt wait the first again. One already waiting still runs.
func (p *Paced) Settled() { p.wait = 0 }

// Insist runs [change] until it goes through, at most [times], and answers the
// last refusal. [pause] is told the first wait and then twice the one before.
func Insist(times int, first time.Duration, pause func(time.Duration), change func() error) error {
	err := change()
	for wait := first; err != nil && times > 1; times-- {
		pause(wait)
		wait *= 2
		err = change()
	}
	return err
}
