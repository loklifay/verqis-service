// Package netstate answers whether the machine has internet at all, so the client
// can tell a blocked server from no connectivity.
package netstate

import (
	"context"
	"sync"
	"time"
)

// State is what the machine believes about the world outside its own network.
type State string

const (
	// Unknown means nothing answered, and reads as go ahead.
	Unknown State = ""

	Validated   State = "validated"
	Unvalidated State = "unvalidated"

	// Portal means the network wants a browser sign-in first, which no server
	// fixes.
	Portal State = "portal"
)

// answerStands covers the burst of states a raise emits. Asking builds a COM
// manager from scratch.
const answerStands = time.Second

// askLimit is how long a caller waits for the machine: every state the service
// sends stamps this answer. D-Bus gives up with it, NLM bounds no call at all.
const askLimit = 2 * time.Second

// recentState keeps one answer of the machine, whose zero value means none.
type recentState[T comparable] struct {
	mutex sync.Mutex
	// ask ends at the context's deadline where the platform can.
	ask   func(ctx context.Context, exclude uint64) T
	now   func() time.Time
	limit time.Duration

	state   T
	exclude uint64
	at      time.Time

	// asking is the one question in flight, which every caller waits on.
	asking *question
}

type question struct {
	answered chan struct{}
	overdue  chan struct{}
	ctx      context.Context
}

// query answers for the machine without the adapter [exclude], cached per adapter,
// the zero value once the machine has not answered within the limit.
func (r *recentState[T]) query(exclude uint64) T {
	var unknown T
	for {
		r.mutex.Lock()
		if !r.at.IsZero() && r.exclude == exclude && r.now().Sub(r.at) < answerStands {
			state := r.state
			r.mutex.Unlock()
			return state
		}
		if r.asking == nil {
			r.asking = r.askLocked(exclude)
		}
		asking := r.asking
		r.mutex.Unlock()

		select {
		case <-asking.answered:
			if asking.ctx.Err() == context.DeadlineExceeded {
				return unknown
			}
		case <-asking.overdue:
			return unknown
		}
	}
}

func (r *recentState[T]) askLocked(exclude uint64) *question {
	ctx, cancel := context.WithTimeout(context.Background(), r.limit)
	asking := &question{answered: make(chan struct{}), overdue: make(chan struct{}), ctx: ctx}
	time.AfterFunc(r.limit, func() { close(asking.overdue) })
	go func() {
		defer cancel()
		state := r.ask(ctx, exclude)
		r.mutex.Lock()
		r.asking = nil
		// A question the deadline cut short is asked again, an answer that came late stands.
		var unknown T
		if ctx.Err() != context.DeadlineExceeded || state != unknown {
			r.state, r.exclude, r.at = state, exclude, r.now()
		}
		r.mutex.Unlock()
		close(asking.answered)
	}()
	return asking
}
