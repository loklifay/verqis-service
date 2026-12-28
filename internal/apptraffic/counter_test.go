package apptraffic

import (
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeProcess struct {
	path           string
	sandboxed      bool
	started, ended time.Time
	exited         bool
	closed         bool
	checked        int
}

func (p *fakeProcess) Path() string       { return p.path }
func (p *fakeProcess) Sandboxed() bool    { return p.sandboxed }
func (p *fakeProcess) Started() time.Time { return p.started }
func (p *fakeProcess) Ended() time.Time   { return p.ended }
func (p *fakeProcess) Exited() bool       { p.checked++; return p.exited }
func (p *fakeProcess) Close()             { p.closed = true }

type machine struct {
	processes map[uint32]*fakeProcess
	opened    int
}

func (m *machine) open(id uint32) (process, error) {
	m.opened++
	found, ok := m.processes[id]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return found, nil
}

var (
	windowsRules = rules{heldIDs: true}
	linuxRules   = rules{casedPaths: true}
)

func hideService(path string) bool { return strings.EqualFold(path, `C:\Verqis\verqis-service.exe`) }

func TestProcessesOfOneProgramAreSummed(t *testing.T) {
	host := &machine{processes: map[uint32]*fakeProcess{
		10: {path: `C:\Apps\Browser\browser.exe`},
		11: {path: `c:\apps\browser\BROWSER.exe`},
		20: {path: `C:\Apps\chat.exe`},
	}}
	counter := newCounter(host.open, hideService, windowsRules)

	counter.Add(10, time.Time{}, Usage{Received: 1000})
	counter.Add(11, time.Time{}, Usage{Received: 500})
	counter.Add(11, time.Time{}, Usage{Sent: 200})
	counter.Add(20, time.Time{}, Usage{Sent: 100})

	want := []Program{
		{Path: `C:\Apps\Browser\browser.exe`, Name: "browser.exe", Usage: Usage{Received: 1500, Sent: 200}},
		{Path: `C:\Apps\chat.exe`, Name: "chat.exe", Usage: Usage{Sent: 100}},
	}
	got := counter.Snapshot()
	// Either spelling of the path may survive the fold.
	got[0].Path = want[0].Path
	got[0].Name = want[0].Name
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestAProgramIsSandboxedWhenAnyOfItsProcessesIs(t *testing.T) {
	host := &machine{processes: map[uint32]*fakeProcess{
		10: {path: `/usr/bin/browser`},
		11: {path: `/usr/bin/browser`, sandboxed: true},
		12: {path: `/usr/bin/chat`},
		13: {path: `/usr/bin/player`, sandboxed: true},
	}}
	counter := newCounter(host.open, hideService, linuxRules)
	for id := range host.processes {
		counter.Add(id, time.Time{}, Usage{Received: 1})
	}
	host.processes[13].exited = true
	counter.Snapshot()

	sandboxed := map[string]bool{}
	for _, program := range counter.Snapshot() {
		sandboxed[program.Path] = program.Sandboxed
	}

	want := map[string]bool{`/usr/bin/browser`: true, `/usr/bin/chat`: false, `/usr/bin/player`: true}
	if !reflect.DeepEqual(sandboxed, want) {
		t.Errorf("sandboxed = %v, want %v", sandboxed, want)
	}
}

func TestTheServiceItselfIsNotCounted(t *testing.T) {
	service := &fakeProcess{path: `C:\Verqis\verqis-service.exe`}
	host := &machine{processes: map[uint32]*fakeProcess{7: service}}
	counter := newCounter(host.open, hideService, windowsRules)

	counter.Add(7, time.Time{}, Usage{Sent: 4096})

	if got := counter.Snapshot(); len(got) != 0 {
		t.Fatalf("got %+v, want nothing", got)
	}
	if !service.closed {
		t.Fatal("the hidden process stayed open")
	}
}

func TestAnExitedProcessKeepsItsBytesAndLetsGoOfTheHandle(t *testing.T) {
	first := &fakeProcess{path: `C:\Apps\tool.exe`}
	host := &machine{processes: map[uint32]*fakeProcess{30: first}}
	counter := newCounter(host.open, hideService, windowsRules)

	counter.Add(30, time.Time{}, Usage{Received: 300})
	first.exited = true
	counter.Snapshot()
	if !first.closed {
		t.Fatal("the exited process stayed open")
	}

	// The id now belongs to another program.
	host.processes[30] = &fakeProcess{path: `C:\Apps\other.exe`}
	counter.Add(30, time.Time{}, Usage{Sent: 50})

	got := counter.Snapshot()
	want := []Program{
		{Path: `C:\Apps\tool.exe`, Name: "tool.exe", Usage: Usage{Received: 300}},
		{Path: `C:\Apps\other.exe`, Name: "other.exe", Usage: Usage{Sent: 50}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// A late event of a process whose id passed on after the snapshot is told from
// the new holder's by its time. One between the two lives belongs to neither.
func TestBytesMovedBeforeAnIDPassedOnStayWithTheProcessThatMovedThem(t *testing.T) {
	began := time.Unix(1_800_000_000, 0)
	first := &fakeProcess{path: `C:\Apps\tool.exe`, started: began}
	host := &machine{processes: map[uint32]*fakeProcess{30: first}}
	counter := newCounter(host.open, hideService, windowsRules)
	counter.now = func() time.Time { return began.Add(5 * time.Second) }

	counter.Add(30, began.Add(time.Second), Usage{Received: 300})
	first.exited, first.ended = true, began.Add(2*time.Second)
	counter.Snapshot()
	host.processes[30] = &fakeProcess{path: `C:\Apps\other.exe`, started: began.Add(3 * time.Second)}

	counter.Add(30, began.Add(1500*time.Millisecond), Usage{Received: 40})
	counter.Add(30, began.Add(4*time.Second), Usage{Sent: 50})
	counter.Add(30, began.Add(2500*time.Millisecond), Usage{Sent: 7})

	got := counter.Snapshot()
	want := []Program{
		{Path: `C:\Apps\tool.exe`, Name: "tool.exe", Usage: Usage{Received: 340}},
		{Path: `C:\Apps\other.exe`, Name: "other.exe", Usage: Usage{Sent: 50}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if unowned := counter.Unowned(); unowned != 7 {
		t.Errorf("%d bytes went to no process, want 7", unowned)
	}
}

func TestAnExitedProcessIsForgottenOnceNoLateEventCanReachIt(t *testing.T) {
	began := time.Unix(1_800_000_000, 0)
	first := &fakeProcess{path: `C:\Apps\tool.exe`, started: began}
	host := &machine{processes: map[uint32]*fakeProcess{30: first}}
	counter := newCounter(host.open, hideService, windowsRules)
	now := began.Add(5 * time.Second)
	counter.now = func() time.Time { return now }

	counter.Add(30, began.Add(time.Second), Usage{Received: 300})
	first.exited, first.ended = true, began.Add(2*time.Second)
	counter.Snapshot()
	now = first.ended.Add(lateFor + time.Second)
	counter.Snapshot()
	host.processes[30] = &fakeProcess{path: `C:\Apps\other.exe`, started: began.Add(3 * time.Second)}

	counter.Add(30, began.Add(1500*time.Millisecond), Usage{Received: 40})

	want := []Program{{Path: `C:\Apps\tool.exe`, Name: "tool.exe", Usage: Usage{Received: 300}}}
	if got := counter.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if unowned := counter.Unowned(); unowned != 40 {
		t.Errorf("%d bytes went to no process, want 40", unowned)
	}
}

// A process that ran shorter than the trace's delay is gone before its first
// bytes arrive, and only the trace's word on its start says whose they were.
func TestBytesOfAProcessGoneBeforeTheyArriveGoToTheImageTheTraceNamed(t *testing.T) {
	began := time.Unix(1_800_000_000, 0)
	host := &machine{processes: map[uint32]*fakeProcess{}}
	counter := newCounter(host.open, hideService, windowsRules)
	counter.now = func() time.Time { return began.Add(5 * time.Second) }

	counter.Began(60, began, `C:\Apps\short.exe`)
	counter.Exited(60, began, began.Add(200*time.Millisecond))
	counter.Began(60, began.Add(time.Second), `C:\Apps\next.exe`)
	counter.Add(60, began.Add(100*time.Millisecond), Usage{Sent: 10_000})
	counter.Add(60, began.Add(1500*time.Millisecond), Usage{Received: 30})
	counter.Add(60, began.Add(500*time.Millisecond), Usage{Sent: 7})

	want := []Program{
		{Path: `C:\Apps\short.exe`, Name: "short.exe", Usage: Usage{Sent: 10_000}},
		{Path: `C:\Apps\next.exe`, Name: "next.exe", Usage: Usage{Received: 30}},
	}
	if got := counter.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if unowned := counter.Unowned(); unowned != 7 {
		t.Errorf("%d bytes went to no process, want 7", unowned)
	}
	if host.opened != 1 {
		t.Errorf("opened %d times, want only for the bytes between the two lives", host.opened)
	}
}

func TestTheServiceStartedAfterTheTraceIsNotCountedEither(t *testing.T) {
	began := time.Unix(1_800_000_000, 0)
	counter := newCounter((&machine{}).open, hideService, windowsRules)

	counter.Began(7, began, `C:\Verqis\verqis-service.exe`)
	counter.Add(7, began.Add(time.Second), Usage{Sent: 4096})

	if got := counter.Snapshot(); len(got) != 0 {
		t.Fatalf("got %+v, want nothing", got)
	}
	if unowned := counter.Unowned(); unowned != 0 {
		t.Errorf("%d bytes of the hidden service went to no process", unowned)
	}
}

// Without the trace's word on starts, a process gone before its bytes is a
// loss, and one closed to the service is told apart from it.
func TestBytesOfAGoneProcessAreLostAndOfADeniedOneSaidApart(t *testing.T) {
	open := func(id uint32) (process, error) {
		if id == 4 {
			return nil, errDenied
		}
		return nil, fs.ErrNotExist
	}
	counter := newCounter(open, hideService, windowsRules)

	counter.Add(4, time.Unix(1_800_000_000, 0), Usage{Received: 300})
	counter.Add(90, time.Unix(1_800_000_000, 0), Usage{Sent: 10_000})

	if unowned, denied := counter.Unowned(), counter.Denied(); unowned != 10_000 || denied != 300 {
		t.Fatalf("%d bytes went to no process and %d to a closed one, want 10000 and 300", unowned, denied)
	}
}

func TestAProcessThatWouldNotOpenIsAskedAboutAgainAfterASnapshot(t *testing.T) {
	host := &machine{processes: map[uint32]*fakeProcess{}}
	counter := newCounter(host.open, hideService, windowsRules)

	counter.Add(40, time.Time{}, Usage{Received: 10})
	counter.Add(40, time.Time{}, Usage{Received: 10})
	if host.opened != 1 {
		t.Fatalf("opened %d times before the snapshot, want 1", host.opened)
	}
	counter.Snapshot()

	host.processes[40] = &fakeProcess{path: `C:\Apps\late.exe`}
	counter.Add(40, time.Time{}, Usage{Received: 10})

	got := counter.Snapshot()
	if len(got) != 1 || got[0].Received != 10 {
		t.Fatalf("got %+v, want late.exe with 10 bytes", got)
	}
}

func TestCloseLetsGoOfEveryProcess(t *testing.T) {
	held := &fakeProcess{path: `C:\Apps\held.exe`}
	host := &machine{processes: map[uint32]*fakeProcess{50: held}}
	counter := newCounter(host.open, hideService, windowsRules)
	counter.Add(50, time.Time{}, Usage{Sent: 1})

	counter.Close()

	if !held.closed {
		t.Fatal("the process stayed open")
	}
}

func TestEqualTotalsAreOrderedByPathWithoutCase(t *testing.T) {
	host := &machine{processes: map[uint32]*fakeProcess{
		1: {path: `C:\Apps\zeta.exe`},
		2: {path: `c:\apps\Beta.exe`},
		3: {path: `C:\Apps\alpha.exe`},
		4: {path: `C:\Apps\busy.exe`},
	}}
	counter := newCounter(host.open, hideService, windowsRules)

	for id := uint32(1); id <= 3; id++ {
		counter.Add(id, time.Time{}, Usage{Sent: 100})
	}
	counter.Add(4, time.Time{}, Usage{Received: 500})

	var got []string
	for _, program := range counter.Snapshot() {
		got = append(got, program.Name)
	}
	if want := []string{"busy.exe", "alpha.exe", "Beta.exe", "zeta.exe"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestAnIDTakenByAnotherProcessBeforeTheSnapshotCountsForTheNewOne(t *testing.T) {
	first := &fakeProcess{path: "/usr/bin/tool"}
	host := &machine{processes: map[uint32]*fakeProcess{30: first}}
	counter := newCounter(host.open, hideService, linuxRules)

	counter.Add(30, time.Time{}, Usage{Received: 300})
	first.exited = true
	host.processes[30] = &fakeProcess{path: "/usr/bin/other"}
	counter.Add(30, time.Time{}, Usage{Sent: 50})

	got := counter.Snapshot()
	want := []Program{
		{Path: "/usr/bin/tool", Name: "tool", Usage: Usage{Received: 300}},
		{Path: "/usr/bin/other", Name: "other", Usage: Usage{Sent: 50}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if !first.closed {
		t.Fatal("the replaced process stayed open")
	}
}

func TestTheLastBytesOfAProcessNothingReplacedStayItsOwn(t *testing.T) {
	first := &fakeProcess{path: "/usr/bin/tool"}
	host := &machine{processes: map[uint32]*fakeProcess{30: first}}
	counter := newCounter(host.open, hideService, linuxRules)

	counter.Add(30, time.Time{}, Usage{Received: 300})
	first.exited = true
	delete(host.processes, 30)
	counter.Add(30, time.Time{}, Usage{Received: 20})

	want := []Program{{Path: "/usr/bin/tool", Name: "tool", Usage: Usage{Received: 320}}}
	if got := counter.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestPathsDifferingInCaseAreTwoProgramsWhereThePlatformSaysSo(t *testing.T) {
	host := &machine{processes: map[uint32]*fakeProcess{
		1: {path: "/opt/app/Tool"},
		2: {path: "/opt/app/tool"},
	}}
	counter := newCounter(host.open, hideService, linuxRules)

	counter.Add(1, time.Time{}, Usage{Sent: 100})
	counter.Add(2, time.Time{}, Usage{Sent: 100})

	want := []Program{
		{Path: "/opt/app/Tool", Name: "Tool", Usage: Usage{Sent: 100}},
		{Path: "/opt/app/tool", Name: "tool", Usage: Usage{Sent: 100}},
	}
	if got := counter.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestBothWaysOfOneReadingAreCheckedAgainstTheOwnerOnce(t *testing.T) {
	first := &fakeProcess{path: "/usr/bin/tool"}
	host := &machine{processes: map[uint32]*fakeProcess{30: first}}
	counter := newCounter(host.open, hideService, linuxRules)
	counter.Add(30, time.Time{}, Usage{Received: 300})
	first.checked = 0

	first.exited = true
	host.processes[30] = &fakeProcess{path: "/usr/bin/other"}
	counter.Add(30, time.Time{}, Usage{Received: 40, Sent: 50})

	if first.checked != 1 {
		t.Fatalf("checked %d times, want 1", first.checked)
	}
	want := []Program{
		{Path: "/usr/bin/tool", Name: "tool", Usage: Usage{Received: 300}},
		{Path: "/usr/bin/other", Name: "other", Usage: Usage{Received: 40, Sent: 50}},
	}
	if got := counter.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func BenchmarkASnapshotOverExitedPrograms(b *testing.B) {
	for _, count := range []int{100, 1_000, 5_000} {
		host := &machine{processes: map[uint32]*fakeProcess{}}
		counter := newCounter(host.open, hideService, windowsRules)
		for id := range uint32(count) {
			host.processes[id] = &fakeProcess{path: fmt.Sprintf(`C:\Apps\program-%d.exe`, id), exited: true}
			counter.Add(id, time.Time{}, Usage{Received: uint64(id) + 1})
		}
		counter.Snapshot()
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			for b.Loop() {
				counter.Snapshot()
			}
		})
	}
}

func BenchmarkAddOfKnownProcesses(b *testing.B) {
	at := time.Unix(1_000, 0)
	b.Run("began", func(b *testing.B) {
		counter := newCounter((&machine{}).open, hideService, windowsRules)
		counter.Began(10, at.Add(-time.Hour), `C:\Program Files\Some Vendor\Browser\Browser.exe`)
		for b.Loop() {
			counter.Add(10, at, Usage{Received: 1200})
		}
	})
	b.Run("opened", func(b *testing.B) {
		host := &machine{processes: map[uint32]*fakeProcess{
			10: {path: `C:\Program Files\Some Vendor\Browser\Browser.exe`},
		}}
		counter := newCounter(host.open, hideService, windowsRules)
		for b.Loop() {
			counter.Add(10, time.Time{}, Usage{Received: 1200})
		}
	})
}
