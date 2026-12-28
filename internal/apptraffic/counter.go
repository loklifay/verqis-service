// Package apptraffic counts the bytes each program sends and receives, for the
// monitor beside the split tunnel list. Nothing outlives the counting: no
// addresses are read and no totals are written down.
package apptraffic

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

type Usage struct {
	Received uint64
	Sent     uint64
}

func (u Usage) total() uint64 { return u.Received + u.Sent }

// Program is one executable's bytes, summed over its processes.
type Program struct {
	Path string
	Name string
	Usage

	// Sandboxed is a Flatpak or Snap program, which the split by program
	// cannot reach.
	Sandboxed bool
}

// process is what a counted id belongs to. Exited is also true once the id
// names another process or another image.
type process interface {
	Path() string
	Sandboxed() bool
	// Zero where the platform does not say, and Ended until the process exits.
	Started() time.Time
	Ended() time.Time
	Exited() bool
	Close()
}

type opener func(id uint32) (process, error)

var (
	// errDenied: the process runs but may not be looked at.
	errDenied = errors.New("the process may not be opened")
	// errNoImage: the id is the kernel's own, no program's.
	errNoImage = errors.New("the process has no image")
)

// rules are how a platform's ids and paths behave.
type rules struct {
	// heldIDs: an open process keeps its id from reuse, so an exit can wait.
	heldIDs bool
	// casedPaths: paths differing only in case are two programs.
	casedPaths bool
}

type counted struct {
	// Nil when the process will not open, has no image or is hidden. Such an entry is dropped at the next snapshot.
	process process
	// Why process is nil, if not for being hidden.
	missing error
	usage   Usage
}

type Counter struct {
	mu     sync.Mutex
	open   opener
	hidden func(path string) bool
	rules  rules
	live   map[uint32]*counted
	// Exited processes, folded by [Counter.key].
	gone map[string]*Program
	// Processes per id, for bytes arriving after the process is gone.
	lives map[uint32][]life
	// Bytes moved when no process the counter knows of held their id.
	unowned uint64
	// Bytes of processes that may not be opened and began before the trace.
	denied uint64
	now    func() time.Time
}

// lateFor outlasts the trace's buffer delay, measured at three seconds at most.
const lateFor = 30 * time.Second

// life is one process of an id. ended is zero until it exits.
type life struct {
	path, key         string
	sandboxed, hidden bool
	started, ended    time.Time
}

func (l life) ran(at time.Time) bool {
	return !at.IsZero() && !at.Before(l.started) && (l.ended.IsZero() || !at.After(l.ended))
}

func newCounter(open opener, hidden func(path string) bool, rules rules) *Counter {
	return &Counter{
		open:   open,
		hidden: hidden,
		rules:  rules,
		live:   make(map[uint32]*counted),
		gone:   make(map[string]*Program),
		lives:  make(map[uint32][]life),
		now:    time.Now,
	}
}

func (c *Counter) key(path string) string {
	if c.rules.casedPaths {
		return path
	}
	return strings.ToLower(path)
}

// Add runs on the trace's thread with what one id moved since the last call, at
// the time the bytes moved where the platform says.
func (c *Counter) Add(id uint32, at time.Time, moved Usage) {
	if moved.total() == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if known, found := c.lifeAt(id, at); found {
		if !known.hidden {
			fold(c.gone, known.key, known.path, known.sandboxed, moved)
		}
		return
	}
	entry, known := c.live[id]
	switch {
	case !known:
		entry = c.opened(id)
	case !c.rules.heldIDs && entry.process != nil && entry.process.Exited():
		// An exited process that nothing replaced keeps its last bytes.
		if successor, err := c.open(id); err == nil {
			c.retire(id, entry)
			entry = c.entryOf(id, successor)
		}
	}
	if entry.process == nil {
		switch {
		case entry.missing == nil, errors.Is(entry.missing, errNoImage):
		case errors.Is(entry.missing, errDenied):
			c.denied += moved.total()
		default:
			c.unowned += moved.total()
		}
		return
	}
	if !at.IsZero() && at.Before(entry.process.Started()) {
		c.unowned += moved.total()
		return
	}
	entry.usage.Received += moved.Received
	entry.usage.Sent += moved.Sent
}

// Began runs on the trace's thread as a process starts, for a platform whose
// trace says so, so its bytes need no open process to be attributed.
func (c *Counter) Began(id uint32, started time.Time, path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	lives := c.lives[id]
	for index := range lives {
		if lives[index].started.Equal(started) {
			return
		}
		// Its exit was lost: the id is held by one process at a time.
		if lives[index].ended.IsZero() && lives[index].started.Before(started) {
			lives[index].ended = started
		}
	}
	c.lives[id] = append(lives, life{path: path, key: c.key(path), hidden: c.hidden(path), started: started})
}

// Exited runs on the trace's thread as a process exits.
func (c *Counter) Exited(id uint32, started, ended time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for index, known := range c.lives[id] {
		if known.started.Equal(started) {
			c.lives[id][index].ended = ended
		}
	}
}

func (c *Counter) lifeAt(id uint32, at time.Time) (life, bool) {
	for _, known := range c.lives[id] {
		if known.ran(at) {
			return known, true
		}
	}
	return life{}, false
}

func (c *Counter) opened(id uint32) *counted {
	opened, err := c.open(id)
	if err != nil {
		entry := &counted{missing: err}
		c.live[id] = entry
		return entry
	}
	return c.entryOf(id, opened)
}

func (c *Counter) entryOf(id uint32, opened process) *counted {
	entry := &counted{}
	if c.hidden(opened.Path()) {
		opened.Close()
	} else {
		entry.process = opened
	}
	c.live[id] = entry
	return entry
}

// retire keeps an exited process's bytes under its program.
func (c *Counter) retire(id uint32, entry *counted) {
	path := entry.process.Path()
	if entry.usage.total() > 0 {
		fold(c.gone, c.key(path), path, entry.process.Sandboxed(), entry.usage)
	}
	if ended := entry.process.Ended(); !ended.IsZero() {
		c.remember(id, life{path: path, key: c.key(path), sandboxed: entry.process.Sandboxed(), started: entry.process.Started(), ended: ended})
	}
	entry.process.Close()
	delete(c.live, id)
}

func (c *Counter) remember(id uint32, exited life) {
	for index, known := range c.lives[id] {
		if known.started.Equal(exited.started) {
			c.lives[id][index].ended = exited.ended
			return
		}
	}
	c.lives[id] = append(c.lives[id], exited)
}

// Snapshot answers every program counted so far, the busiest first.
func (c *Counter) Snapshot() []Program {
	counted := c.folded()
	slices.SortFunc(counted, func(left, right keyedProgram) int {
		if order := cmp.Compare(right.program.total(), left.program.total()); order != 0 {
			return order
		}
		if order := strings.Compare(strings.ToLower(left.key), strings.ToLower(right.key)); order != 0 {
			return order
		}
		return strings.Compare(left.key, right.key)
	})
	programs := make([]Program, len(counted))
	for index, entry := range counted {
		programs[index] = entry.program
	}
	return programs
}

// keyedProgram carries the [Counter.key] the program was folded by.
type keyedProgram struct {
	key     string
	program Program
}

// folded sums the processes by program under the lock [Counter.Add] takes on
// the trace's thread, so everything else is left to the caller.
func (c *Counter) folded() []keyedProgram {
	c.mu.Lock()
	defer c.mu.Unlock()

	totals := make(map[string]*Program, len(c.gone)+len(c.live))
	copies := make([]Program, 0, len(c.gone))
	for key, program := range c.gone {
		copies = append(copies, *program)
		totals[key] = &copies[len(copies)-1]
	}
	for id, entry := range c.live {
		if entry.process == nil {
			delete(c.live, id)
			continue
		}
		// Opened for bytes that turned out to be another's: nothing of its own yet.
		if entry.usage.total() > 0 {
			path := entry.process.Path()
			fold(totals, c.key(path), path, entry.process.Sandboxed(), entry.usage)
		}
		if entry.process.Exited() {
			c.retire(id, entry)
		}
	}
	for id, lives := range c.lives {
		lives = slices.DeleteFunc(lives, func(known life) bool {
			return !known.ended.IsZero() && c.now().Sub(known.ended) > lateFor
		})
		if len(lives) == 0 {
			delete(c.lives, id)
		} else {
			c.lives[id] = lives
		}
	}

	counted := make([]keyedProgram, 0, len(totals))
	for key, program := range totals {
		counted = append(counted, keyedProgram{key: key, program: *program})
	}
	return counted
}

// Unowned is what moved when no process the counter knows of held its id:
// one that exited before its bytes arrived, unless the trace told of it.
func (c *Counter) Unowned() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unowned
}

// Denied is what moved for processes the service may not open, of which the
// trace did not tell.
func (c *Counter) Denied() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.denied
}

func (c *Counter) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, entry := range c.live {
		if entry.process != nil {
			entry.process.Close()
		}
		delete(c.live, id)
	}
}

func fold(into map[string]*Program, key, path string, sandboxed bool, usage Usage) {
	program, found := into[key]
	if !found {
		program = &Program{Path: path, Name: baseName(path)}
		into[key] = program
	}
	program.Sandboxed = program.Sandboxed || sandboxed
	program.Received += usage.Received
	program.Sent += usage.Sent
}

// baseName cuts at either separator: the path is a Windows one whatever builds
// the tests.
func baseName(path string) string {
	return path[strings.LastIndexAny(path, `\/`)+1:]
}
