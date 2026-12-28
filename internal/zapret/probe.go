package zapret

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"verqis.local/dpiprobe"
)

// Outcome is one candidate's answer, in the shape the Android router reports
// and the service sends its client.
type Outcome struct {
	Index    int    `json:"index"`
	Answered bool   `json:"ok"`
	Millis   int64  `json:"millis,omitempty"`
	Problem  string `json:"error,omitempty"`
	// HTTP3 is whether an answer's head offered HTTP/3 in Alt-Svc. Always sent: a
	// client reads it missing as a service that does not tell, not as «no».
	HTTP3 bool `json:"h3"`
	// Answer, V2 and Prelude are a QUIC probe's: what the server's first packet
	// was, and whether a version 2 Initial, or one of version 1 after a reserved
	// prelude, got through where the plain version 1 did not.
	Answer  string `json:"answer,omitempty"`
	V2      *bool  `json:"v2,omitempty"`
	Prelude *bool  `json:"prelude,omitempty"`
	// Unreachable is a failure the candidate had no part in: no connection was
	// made to any address, where none ever was in this search.
	Unreachable bool `json:"unreachable,omitempty"`
	// Spoofed is the unreachable name of [dpiprobe.ErrSpoofed].
	Spoofed bool `json:"spoofed,omitempty"`
}

// Search names the client's run a call belongs to, which keeps what it learned of
// the names and their addresses, and whether only the first address is asked: a
// quick pass the rest confirm later. A zero Run is a call of its own.
type Search struct {
	Run       int64
	FirstOnly bool
}

var ErrProbeBusy = errors.New("a search is already running")

// One candidate's winws2 comes up within [readyTimeout] and goes down after.
// The name is resolved once per run, one silent resolver taking [resolverTimeout]
// at most so the next is asked in time.
const (
	startAllowance   = 25 * time.Second
	resolveAllowance = 10 * time.Second
	resolverTimeout  = 4 * time.Second
)

// Budget is the longest a search of [candidates] runs while every step keeps
// to its own bound: the start, then each address with [timeout] of its own.
func Budget(candidates int, timeout time.Duration) time.Duration {
	return resolveAllowance + time.Duration(candidates)*(startAllowance+dpiprobe.TargetsAtMost*timeout)
}

// Prober tries strategies on one name outside any session, like blockcheck2:
// a TLS handshake to ServerHello with the certificate checked, since a box that
// answers with its own certificate has taken the connection over.
type Prober struct {
	Target    Target
	Start     func(context.Context, Invocation) (Stopper, error)
	Physical  func() (v4, v6 uint32, err error)
	Resolve   func(ctx context.Context, name string) ([]netip.Addr, error)
	Handshake func(ctx context.Context, name string, address netip.Addr, bind uint32) (reply dpiprobe.Reply, connected bool, err error)
	QUIC      func(ctx context.Context, name string, address netip.Addr, bind uint32, version dpiprobe.QUICVersion, prelude bool) (dpiprobe.QUICReply, error)

	mutex   sync.Mutex
	running bool
	run     int64
	stop    context.CancelFunc
	// stopped is the run stopped last, whose call may arrive after its stop.
	stopped int64

	memo    *runMemo
	memoRun int64
}

// Stopper is a run the prober ends after each candidate. Done closes and Err
// says why once it ended of itself.
type Stopper interface {
	Stop()
	Done() <-chan struct{}
	Err() error
}

// Probe answers the candidates measured before the end, a [Prober.Stop] or the
// end of [parent]. A failure that end cut short was never measured and is left out.
func (p *Prober) Probe(
	parent context.Context, search Search, name string, candidates []Strategy, timeout time.Duration,
) ([]Outcome, error) {
	ctx, done, err := p.beginRun(parent, search.Run)
	if err != nil {
		return nil, err
	}
	defer done()
	memo := p.memoOf(search.Run)
	targets, v4, v6, err := p.targets(ctx, name, memo)
	// An end cutting the lookup short says nothing of the name.
	if ctx.Err() != nil {
		return []Outcome{}, nil
	}
	if unresolved, ok := errors.AsType[unresolvedError](err); ok {
		outcomes := make([]Outcome, len(candidates))
		for index := range outcomes {
			outcomes[index] = Outcome{
				Index: index, Problem: unresolved.Error(), Unreachable: true, Spoofed: errors.Is(err, dpiprobe.ErrSpoofed),
			}
		}
		return outcomes, nil
	}
	if err != nil {
		return nil, err
	}

	outcomes := make([]Outcome, 0, len(candidates))
	for index, candidate := range candidates {
		if ctx.Err() != nil {
			break
		}
		usable := memo.usable(targets, search.FirstOnly)
		outcome := p.try(ctx, index, name, candidate, usable, []uint32{v4, v6}, timeout, &memo.reach)
		if !outcome.Answered && ctx.Err() != nil {
			break
		}
		outcomes = append(outcomes, outcome)
	}
	return outcomes, nil
}

// memoOf is what [run] learned so far. A call of its own starts afresh.
func (p *Prober) memoOf(run int64) *runMemo {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.memo == nil || run == 0 || run != p.memoRun {
		p.memo, p.memoRun = &runMemo{resolved: map[lookupKey][]netip.Addr{}}, run
	}
	return p.memo
}

// runMemo is what one run learned: the addresses of its names, so that every candidate meets
// the same CDN node, and which of them a connection reached. One call at a time holds it.
type runMemo struct {
	reach    dpiprobe.Reach
	resolved map[lookupKey][]netip.Addr
}

// lookupKey is a name on one network: a lookup on another says nothing of this one.
type lookupKey struct {
	name   string
	v4, v6 uint32
}

// usable is [targets] without the addresses no plain connection reached, the
// first alone for a quick pass.
func (m *runMemo) usable(targets []target, firstOnly bool) []target {
	addresses := make([]netip.Addr, 0, len(targets))
	for _, aimed := range targets {
		addresses = append(addresses, aimed.address)
	}
	kept := m.reach.Usable(addresses)
	usable := make([]target, 0, len(kept))
	for _, aimed := range targets {
		if slices.Contains(kept, aimed.address) {
			usable = append(usable, aimed)
		}
	}
	if firstOnly && len(usable) > 1 {
		usable = usable[:1]
	}
	return usable
}

// TryQUIC sends one QUIC Initial for [name] to its addresses, as the Android router does, and
// passes on the first answer: a CDN address may not speak QUIC. No winws2 runs. A name silent on
// version 1 is asked again with version 2 and with a reserved prelude.
func (p *Prober) TryQUIC(parent context.Context, run int64, name string, timeout time.Duration) (Outcome, error) {
	ctx, done, err := p.beginRun(parent, run)
	if err != nil {
		return Outcome{}, err
	}
	defer done()
	memo := p.memoOf(run)
	targets, _, _, err := p.targets(ctx, name, memo)
	if ended := ctx.Err(); ended != nil {
		return Outcome{}, ended
	}
	if err != nil {
		return Outcome{}, err
	}
	if targets = memo.usable(targets, false); len(targets) == 0 {
		return Outcome{}, unresolvedError{errNoneReached}
	}

	var outcome Outcome
	for _, aimed := range targets {
		attempt, cancel := context.WithTimeout(ctx, timeout)
		reply, err := p.QUIC(attempt, name, aimed.address, aimed.bind, dpiprobe.QUICv1, false)
		cancel()
		if err == nil {
			return Outcome{Answered: true, Millis: reply.Elapsed.Milliseconds(), Answer: string(reply.Answer)}, nil
		}
		if outcome.Problem == "" {
			outcome.Problem = dpiprobe.Family(aimed.address) + ": " + err.Error()
		}
	}
	again := func(version dpiprobe.QUICVersion, prelude bool) *bool {
		if len(targets) == 0 || ctx.Err() != nil {
			return nil
		}
		attempt, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		_, err := p.QUIC(attempt, name, targets[0].address, targets[0].bind, version, prelude)
		passed := err == nil
		return &passed
	}
	outcome.V2 = again(dpiprobe.QUICv2, false)
	outcome.Prelude = again(dpiprobe.QUICv1, true)
	if err := ctx.Err(); err != nil {
		return Outcome{}, err
	}
	return outcome, nil
}

func (p *Prober) beginRun(parent context.Context, run int64) (context.Context, func(), error) {
	ctx, cancel := context.WithCancel(parent)
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.running {
		cancel()
		return nil, nil, ErrProbeBusy
	}
	if run != 0 && run == p.stopped {
		cancel()
	}
	p.running, p.run, p.stop = true, run, cancel
	return ctx, func() {
		cancel()
		p.mutex.Lock()
		p.running, p.run, p.stop = false, 0, nil
		p.mutex.Unlock()
	}, nil
}

// unresolvedError is a name with no address to try, which says nothing of the others.
type unresolvedError struct{ error }

func (e unresolvedError) Unwrap() error { return e.error }

var (
	errNoFamily    = errors.New("the name has no address of a family this machine reaches")
	errNoneReached = errors.New("no address of the name was reached")
)

func (p *Prober) targets(ctx context.Context, name string, memo *runMemo) ([]target, uint32, uint32, error) {
	v4, v6, err := p.Physical()
	if err != nil {
		return nil, 0, 0, err
	}
	if v4 == 0 && v6 == 0 {
		return nil, 0, 0, ErrNoInterface
	}
	key := lookupKey{strings.ToLower(name), v4, v6}
	addresses, known := memo.resolved[key]
	if !known {
		asking, cancel := context.WithTimeout(ctx, resolveAllowance)
		defer cancel()
		addresses, err = p.Resolve(asking, name)
		if errors.Is(err, ErrNoInterface) {
			return nil, 0, 0, err
		}
		if err != nil {
			return nil, 0, 0, unresolvedError{err}
		}
	}
	if dpiprobe.Spoofed(addresses) {
		return nil, 0, 0, unresolvedError{dpiprobe.ErrSpoofed}
	}
	targets := pick(addresses, v4, v6)
	if len(targets) == 0 {
		return nil, 0, 0, unresolvedError{errNoFamily}
	}
	memo.resolved[key] = addresses
	return targets, v4, v6, nil
}

// Stop ends the call running for [run], or whichever runs where [run] is
// zero, so a stop late for its own run does not end the next one. A call of
// [run] that comes later is over at once, and what [run] learned goes with it.
func (p *Prober) Stop(run int64) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.stop != nil && (run == 0 || run == p.run) {
		p.stop()
	}
	if run != 0 {
		p.stopped = run
	}
	if run != 0 && run == p.memoRun {
		p.memo, p.memoRun = nil, 0
	}
}

// try answers whether every target took the handshake, as one frozen address
// breaks the site for whoever lands on it. Each target has [timeout] of its own.
func (p *Prober) try(
	ctx context.Context, index int, name string, candidate Strategy,
	targets []target, interfaces []uint32, timeout time.Duration, reach *dpiprobe.Reach,
) Outcome {
	outcome := Outcome{Index: index}
	var engine Stopper
	if len(targets) == 0 {
		outcome.Problem, outcome.Unreachable = errNoneReached.Error(), true
		return outcome
	}
	plan := Plan{Profiles: []Profile{{Names: []string{name}, Strategy: candidate}}}
	if err := plan.validate(); err != nil {
		outcome.Problem = err.Error()
		return outcome
	}
	if !candidate.empty() {
		only := make([]netip.Addr, 0, len(targets))
		for _, aimed := range targets {
			only = append(only, aimed.address)
		}
		invocation, err := Build(plan, Environment{
			Interfaces: interfaces,
			Only:       only,
		}, rand.Reader, p.Target)
		if err != nil {
			outcome.Problem = err.Error()
			return outcome
		}
		run, err := p.Start(ctx, invocation)
		if err != nil {
			outcome.Problem = err.Error()
			return outcome
		}
		defer run.Stop()
		engine = run
	}
	if err := endedOf(engine); err != nil {
		outcome.Problem = err.Error()
		return outcome
	}

	binds := make(map[netip.Addr]uint32, len(targets))
	addresses := make([]netip.Addr, 0, len(targets))
	for _, aimed := range targets {
		binds[aimed.address] = aimed.bind
		addresses = append(addresses, aimed.address)
	}
	verdict := dpiprobe.Walk(ctx, addresses, func(ctx context.Context, address netip.Addr) (time.Duration, error) {
		attempt, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		started := time.Now()
		reply, connected, err := p.Handshake(attempt, name, address, binds[address])
		outcome.HTTP3 = outcome.HTTP3 || reply.HTTP3
		return time.Since(started), reach.Judge(address, connected, candidate.empty(), err)
	})
	if err := endedOf(engine); err != nil {
		outcome.Problem = err.Error()
		return outcome
	}
	outcome.Answered = verdict.Answered
	outcome.Millis = verdict.Slowest.Milliseconds()
	outcome.Problem = verdict.Problem
	outcome.Unreachable = verdict.Unreachable
	return outcome
}

// endedOf is why [engine] ended before the prober stopped it, nil while it runs
// or where the candidate started none: a handshake it did not shape says
// nothing of the candidate.
func endedOf(engine Stopper) error {
	if engine == nil {
		return nil
	}
	select {
	case <-engine.Done():
		return fmt.Errorf("%s ended under the check: %w", Program, engine.Err())
	default:
		return nil
	}
}

// target is one address a candidate must answer on, with the interface of its
// family.
type target struct {
	address netip.Addr
	bind    uint32
}

// pick is the shared rule over the families this machine has an interface of,
// each address leaving by its family's.
func pick(addresses []netip.Addr, v4, v6 uint32) []target {
	picked := dpiprobe.Targets(addresses, v4 != 0, v6 != 0)
	targets := make([]target, 0, len(picked))
	for _, address := range picked {
		bind := v6
		if address.Is4() {
			bind = v4
		}
		targets = append(targets, target{address: address, bind: bind})
	}
	return targets
}

func (s Strategy) empty() bool {
	return len(s.TLS.Split) == 0 && !s.TLS.Fake &&
		len(s.HTTP.Split) == 0 && !s.HTTP.Fake &&
		s.Datagram.Fake == nil && !s.BlockQuic
}
