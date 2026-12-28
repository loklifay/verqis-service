package winsvc

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// fakeRegistration refuses the first [refusals] writes, as a busy SCM would.
type fakeRegistration struct {
	refusals int
	writes   int
	actions  []mgr.RecoveryAction
	period   uint32
	config   mgr.Config
}

func (r *fakeRegistration) refuse() bool {
	r.writes++
	return r.writes <= r.refusals
}

func (r *fakeRegistration) RecoveryActions() ([]mgr.RecoveryAction, error) { return r.actions, nil }
func (r *fakeRegistration) ResetPeriod() (uint32, error)                   { return r.period, nil }
func (r *fakeRegistration) Config() (mgr.Config, error)                    { return r.config, nil }

func (r *fakeRegistration) SetRecoveryActions(actions []mgr.RecoveryAction, period uint32) error {
	if r.refuse() {
		return errors.New("the SCM database is locked")
	}
	r.actions, r.period = actions, period
	return nil
}

func (r *fakeRegistration) UpdateConfig(config mgr.Config) error {
	if r.refuse() {
		return errors.New("the SCM database is locked")
	}
	r.config = config
	return nil
}

func TestARegistrationTheSCMRefusedIsRepairedOnTheNextCheck(t *testing.T) {
	service := &fakeRegistration{refusals: 1, config: mgr.Config{StartType: mgr.StartManual}}
	open := func() (registration, func(), error) { return service, func() {}, nil }
	var waited []time.Duration

	keepConfigured(open, configurePauses, func(pause time.Duration) { waited = append(waited, pause) })

	if len(waited) != 1 {
		t.Errorf("checked again after %v, want one pause", waited)
	}
	if !slices.Equal(service.actions, recoveryActions) || service.period != recoveryResetPeriod {
		t.Errorf("recovery reads %v every %d s", service.actions, service.period)
	}
	if service.config.StartType != mgr.StartAutomatic || !dependsOnFilteringEngine(service.config.Dependencies) {
		t.Errorf("the service starts as %d after %v", service.config.StartType, service.config.Dependencies)
	}
}

func TestARegistrationThatNeverOpensIsCheckedOnlySoOften(t *testing.T) {
	open := func() (registration, func(), error) { return nil, nil, errors.New("access denied") }
	checks := 0

	keepConfigured(open, configurePauses, func(time.Duration) { checks++ })

	if checks != len(configurePauses) {
		t.Errorf("checked again %d times, want %d", checks, len(configurePauses))
	}
}

// startingService refuses a stop for its first [starting] queries, as a service
// in START_PENDING does, and stops a little after it accepts one.
type startingService struct {
	starting int
	queries  int
	asked    int
	stopping int
	refusal  error
}

func (s *startingService) Query() (svc.Status, error) {
	s.queries++
	switch {
	case s.queries <= s.starting:
		return svc.Status{State: svc.StartPending}, nil
	case s.stopping > 0:
		s.stopping--
		return svc.Status{State: svc.StopPending}, nil
	case s.asked > s.starting:
		return svc.Status{State: svc.Stopped}, nil
	default:
		return svc.Status{State: svc.Running}, nil
	}
}

func (s *startingService) Control(svc.Cmd) (svc.Status, error) {
	s.asked++
	if s.queries <= s.starting {
		return svc.Status{}, s.refusal
	}
	s.stopping = 2
	return svc.Status{State: svc.StopPending}, nil
}

// A process that has not told the SCM what it accepts yet is refused by the second.
func TestAServiceStillStartingIsStoppedBeforeItIsDeleted(t *testing.T) {
	for _, refusal := range []error{windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL, windows.ERROR_INVALID_SERVICE_CONTROL} {
		service := &startingService{starting: 3, refusal: refusal}

		err := stopBeforeDelete(service, time.Now().Add(time.Minute), func(time.Duration) {})

		if err != nil {
			t.Fatalf("the stop was not confirmed after %v: %v", refusal, err)
		}
		if service.asked != 4 {
			t.Errorf("the stop was asked %d times, want three refusals and one accepted", service.asked)
		}
	}
}

// dyingService ends on the control without answering it, as the original's does.
type dyingService struct{ dead bool }

func (s *dyingService) Query() (svc.Status, error) {
	if s.dead {
		return svc.Status{State: svc.Stopped}, nil
	}
	return svc.Status{State: svc.Running}, nil
}

func (s *dyingService) Control(svc.Cmd) (svc.Status, error) {
	s.dead = true
	return svc.Status{}, windows.ERROR_BROKEN_PIPE
}

func TestAServiceThatDiesOnTheStopIsStopped(t *testing.T) {
	err := stopBeforeDelete(&dyingService{}, time.Now().Add(time.Minute), func(time.Duration) {})

	if err != nil {
		t.Errorf("a dead service was taken for one that refused: %v", err)
	}
}

func TestARunningServiceThatTakesNoStopIsNotAskedAgain(t *testing.T) {
	service := &deafService{}

	err := stopBeforeDelete(service, time.Now().Add(time.Minute), func(time.Duration) {})

	if !errors.Is(err, windows.ERROR_INVALID_SERVICE_CONTROL) || service.asked != 1 {
		t.Errorf("asked %d times, ended in %v", service.asked, err)
	}
}

type deafService struct{ asked int }

func (*deafService) Query() (svc.Status, error) { return svc.Status{State: svc.Running}, nil }

func (s *deafService) Control(svc.Cmd) (svc.Status, error) {
	s.asked++
	return svc.Status{}, windows.ERROR_INVALID_SERVICE_CONTROL
}

func TestAServiceThatNeverStopsIsNotTakenForStopped(t *testing.T) {
	service := &startingService{starting: 1 << 30, refusal: windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL}

	err := stopBeforeDelete(service, time.Now(), func(time.Duration) {})

	if err == nil {
		t.Error("a service still starting was taken for stopped")
	}
}

type stoppingService struct {
	lasts  time.Duration
	plan   time.Duration
	stages []time.Duration
	began  time.Time
	starts []svc.State
}

func (s *stoppingService) Query() (svc.Status, error) {
	if s.began.IsZero() {
		return svc.Status{State: svc.Running}, nil
	}
	past := time.Since(s.began)
	if len(s.starts) > 0 {
		return svc.Status{State: svc.Running}, nil
	}
	if past >= s.lasts {
		return svc.Status{State: svc.Stopped}, nil
	}
	status := svc.Status{State: svc.StopPending}
	for i, stage := range s.stages {
		if past >= stage {
			status.CheckPoint, status.WaitHint = uint32(i), uint32((s.plan - stage).Milliseconds())
		}
	}
	return status, nil
}

func (s *stoppingService) Control(svc.Cmd) (svc.Status, error) {
	s.began = time.Now()
	return s.Query()
}

func (s *stoppingService) Start(...string) error {
	state, _ := s.Query()
	s.starts = append(s.starts, state.State)
	return nil
}

func TestAStopIsWaitedForAsLongAsItTellsOfItsProgress(t *testing.T) {
	const never = time.Hour
	for _, entry := range []struct {
		name    string
		service stoppingService
		gone    bool
		within  time.Duration
	}{
		{"a tunnel slow to come down", stoppingService{lasts: 25 * time.Second, plan: 35 * time.Second,
			stages: []time.Duration{0, time.Second}}, true, 26 * time.Second},
		{"the whole plan of the service", stoppingService{lasts: 35 * time.Second, plan: 35 * time.Second,
			stages: []time.Duration{0, 30 * time.Second}}, true, 36 * time.Second},
		{"a driver that tells nothing", stoppingService{lasts: never}, false, 21 * time.Second},
		{"a stop that hangs", stoppingService{lasts: never, plan: 35 * time.Second,
			stages: []time.Duration{0}}, false, 38 * time.Second},
		{"a stop that promises without end", stoppingService{lasts: never, plan: never,
			stages: []time.Duration{0, 10 * time.Second, 20 * time.Second, 30 * time.Second}}, false, 46 * time.Second},
	} {
		t.Run(entry.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				asked := time.Now()

				err := stopBeforeDelete(&entry.service, asked.Add(stateTimeout), time.Sleep)

				if gone := err == nil; gone != entry.gone {
					t.Errorf("the stop ended in %v, want it seen through: %v", err, entry.gone)
				}
				if took := time.Since(asked); took > entry.within {
					t.Errorf("waited %v, want no more than %v", took, entry.within)
				}
			})
		})
	}
}

func TestAServiceStillStoppingIsStartedOnlyOnceStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service := &stoppingService{lasts: 25 * time.Second, plan: 35 * time.Second, stages: []time.Duration{0}}
		_, _ = service.Control(svc.Stop)

		if err := startOnceStopped(service, ManagerName, time.Sleep); err != nil {
			t.Fatalf("the service did not start again: %v", err)
		}

		if !slices.Equal(service.starts, []svc.State{svc.Stopped}) {
			t.Errorf("started in states %v, want once stopped", service.starts)
		}
	})
}

func startWaiting(t *testing.T) (*exec.Cmd, windows.Handle) {
	t.Helper()
	child := exec.Command("cmd", "/c", "pause")
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(process) })
	return child, process
}

func TestAProcessStillRunningIsNotTakenForGone(t *testing.T) {
	_, process := startWaiting(t)

	if err := awaitExit(process, 100*time.Millisecond); err == nil {
		t.Error("a running process was taken for gone")
	}
}

func TestTheExitOfTheProcessIsWaitedFor(t *testing.T) {
	child, process := startWaiting(t)
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}

	if err := awaitExit(process, 10*time.Second); err != nil {
		t.Errorf("the exit was not seen: %v", err)
	}
}

// scriptedService answers [states] in turn, the last one for good, and fails
// its queries while [refusals] last.
type scriptedService struct {
	states    []svc.Status
	refusals  int
	queries   int
	starts    int
	processID uint32
}

func (s *scriptedService) Query() (svc.Status, error) {
	if s.refusals > 0 {
		s.refusals--
		return svc.Status{}, windows.ERROR_ACCESS_DENIED
	}
	status := s.states[min(s.queries, len(s.states)-1)]
	s.queries++
	status.ProcessId = s.processID
	return status, nil
}

func (s *scriptedService) Start(...string) error {
	s.starts++
	return nil
}

func TestAStartAnotherCallBeganIsWaitedOutWithoutAskingAgain(t *testing.T) {
	service := &scriptedService{states: []svc.Status{
		{State: svc.StartPending}, {State: svc.StartPending}, {State: svc.Running},
	}}

	if err := startAndWait(service, "split", func(time.Duration) {}); err != nil {
		t.Fatalf("the start was not seen through: %v", err)
	}
	if service.starts != 0 || service.queries != 3 {
		t.Errorf("asked to start %d times over %d queries, want none over three", service.starts, service.queries)
	}
}

func TestAStartAnotherCallBeganThatStopsGivesItsReason(t *testing.T) {
	service := &scriptedService{states: []svc.Status{
		{State: svc.StartPending}, {State: svc.Stopped, ServiceSpecificExitCode: ExitPipeUnavailable},
	}}

	err := startAndWait(service, ManagerName, func(time.Duration) {})

	if err == nil || !strings.Contains(err.Error(), Reason(ExitPipeUnavailable)) {
		t.Errorf("a start that stopped reads %v", err)
	}
}

func TestTheStoppedBeforeAStartIsNotItsFailure(t *testing.T) {
	service := &scriptedService{states: []svc.Status{
		{State: svc.Stopped}, {State: svc.Stopped}, {State: svc.StartPending}, {State: svc.Running},
	}}

	if err := startAndWait(service, ManagerName, func(time.Duration) {}); err != nil {
		t.Fatalf("the start was taken for failed: %v", err)
	}
	if service.starts != 1 {
		t.Errorf("asked to start %d times", service.starts)
	}
}

// fakeProcess answers the ways of [processOf]: [plain] and [debugging] fail
// the opens, and the process is listed until [exitsAfter] readings, then under
// [after] if it is set.
type fakeProcess struct {
	plain, debugging error
	listErr          error
	exitsAfter       int
	after            int64
	readings         int
	debuggingAsked   int
}

const fakeCreated = 1000

func (p *fakeProcess) ways() exitWays {
	return exitWays{
		open: func(uint32) (windows.Handle, error) {
			if p.plain != nil {
				return 0, p.plain
			}
			return 7, nil
		},
		openDebugging: func(uint32) (windows.Handle, error) {
			p.debuggingAsked++
			if p.debugging != nil {
				return 0, p.debugging
			}
			return 8, nil
		},
		listed: func(uint32) (int64, bool, error) {
			p.readings++
			switch {
			case p.listErr != nil:
				return 0, false, p.listErr
			case p.readings <= p.exitsAfter:
				return fakeCreated, true, nil
			case p.after != 0:
				return p.after, true, nil
			default:
				return 0, false, nil
			}
		},
	}
}

func running() *scriptedService {
	return &scriptedService{states: []svc.Status{{State: svc.Running}}, processID: 42}
}

func TestAProcessThatOpensIsWaitedForByItsHandle(t *testing.T) {
	process := &fakeProcess{exitsAfter: 1 << 30}

	exit, err := processOf(running(), ManagerName, process.ways())

	if err != nil || exit == nil || exit.handle != 7 {
		t.Fatalf("the process reads %+v, %v", exit, err)
	}
	if process.debuggingAsked != 0 {
		t.Error("SeDebugPrivilege was enabled for a process that opened without it")
	}
}

func TestAProcessThatRefusesAnAdministratorIsOpenedAsADebugger(t *testing.T) {
	process := &fakeProcess{plain: windows.ERROR_ACCESS_DENIED, exitsAfter: 1 << 30}

	exit, err := processOf(running(), ManagerName, process.ways())

	if err != nil || exit == nil || exit.handle != 8 {
		t.Errorf("the process reads %+v, %v", exit, err)
	}
}

func TestOnlyARefusalAsksForTheDebugger(t *testing.T) {
	process := &fakeProcess{plain: windows.ERROR_NOT_ENOUGH_MEMORY, exitsAfter: 1 << 30}

	exit, err := processOf(running(), ManagerName, process.ways())

	if process.debuggingAsked != 0 {
		t.Error("SeDebugPrivilege was enabled after a failure that was not a refusal")
	}
	if err != nil || exit == nil || exit.created != fakeCreated {
		t.Errorf("the process reads %+v, %v, want it watched in the process list", exit, err)
	}
}

func TestAProcessThatNeverOpensIsWatchedInTheProcessListUntilItLeaves(t *testing.T) {
	process := &fakeProcess{plain: windows.ERROR_ACCESS_DENIED, debugging: windows.ERROR_ACCESS_DENIED, exitsAfter: 3}

	exit, err := processOf(running(), ManagerName, process.ways())
	if err != nil || exit == nil || exit.handle != 0 {
		t.Fatalf("the process reads %+v, %v", exit, err)
	}
	if err := exit.await(time.Now().Add(time.Minute), func(time.Duration) {}); err != nil {
		t.Fatalf("the exit was not seen: %v", err)
	}
	if process.readings != 4 {
		t.Errorf("the list was read %d times, want once to watch, twice still running and once gone", process.readings)
	}
}

func TestAProcessIdTakenByAnotherProcessIsAnExit(t *testing.T) {
	process := &fakeProcess{
		plain: windows.ERROR_ACCESS_DENIED, debugging: windows.ERROR_ACCESS_DENIED,
		exitsAfter: 1, after: fakeCreated + 1,
	}

	exit, err := processOf(running(), ManagerName, process.ways())
	if err != nil || exit == nil {
		t.Fatalf("the process reads %+v, %v", exit, err)
	}

	if err := exit.await(time.Now().Add(time.Minute), func(time.Duration) {}); err != nil {
		t.Errorf("a reused id was taken for the same process: %v", err)
	}
}

func TestAListedProcessThatStaysIsNotTakenForGone(t *testing.T) {
	process := &fakeProcess{plain: windows.ERROR_ACCESS_DENIED, debugging: windows.ERROR_ACCESS_DENIED, exitsAfter: 1 << 30}
	exit, err := processOf(running(), ManagerName, process.ways())
	if err != nil || exit == nil {
		t.Fatalf("the process reads %+v, %v", exit, err)
	}

	if err := exit.await(time.Now(), func(time.Duration) {}); err == nil {
		t.Error("a process still listed was taken for gone")
	}
}

func TestAProcessListThatStopsReadingIsNotAnExit(t *testing.T) {
	process := &fakeProcess{plain: windows.ERROR_ACCESS_DENIED, debugging: windows.ERROR_ACCESS_DENIED, exitsAfter: 1 << 30}
	exit, err := processOf(running(), ManagerName, process.ways())
	if err != nil || exit == nil {
		t.Fatalf("the process reads %+v, %v", exit, err)
	}
	process.listErr = windows.STATUS_ACCESS_DENIED

	if err := exit.await(time.Now(), func(time.Duration) {}); err == nil {
		t.Error("a list that did not read was taken for the process gone")
	}
}

func TestAProcessThatCannotBeWaitedForIsNotTakenForGone(t *testing.T) {
	process := &fakeProcess{
		plain: windows.ERROR_ACCESS_DENIED, debugging: windows.ERROR_ACCESS_DENIED,
		listErr: windows.STATUS_ACCESS_DENIED,
	}

	if _, err := processOf(running(), ManagerName, process.ways()); err == nil {
		t.Error("a process that could not be opened or listed was taken for none")
	}
}

func TestAServiceWhoseProcessIsUnknownIsNotTakenForGone(t *testing.T) {
	service := &scriptedService{states: []svc.Status{{State: svc.Running}}, refusals: 1}

	if _, err := processOf(service, ManagerName, (&fakeProcess{}).ways()); err == nil {
		t.Error("a service that did not answer was taken for one with no process")
	}
}

func TestAProcessAlreadyGoneIsNone(t *testing.T) {
	service := &scriptedService{states: []svc.Status{{State: svc.StopPending}}, processID: 42}
	process := &fakeProcess{plain: windows.ERROR_INVALID_PARAMETER}

	exit, err := processOf(service, ManagerName, process.ways())

	if err != nil || exit != nil {
		t.Errorf("a process gone reads %+v, %v", exit, err)
	}
}

func TestAProcessGoneFromTheListIsNone(t *testing.T) {
	process := &fakeProcess{plain: windows.ERROR_ACCESS_DENIED, debugging: windows.ERROR_ACCESS_DENIED}

	exit, err := processOf(running(), ManagerName, process.ways())

	if err != nil || exit != nil {
		t.Errorf("a process gone reads %+v, %v", exit, err)
	}
}

func TestTheProcessListCarriesTheCreationTimeOfAProcess(t *testing.T) {
	child, _ := startWaiting(t)
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(process, &created, &exited, &kernel, &user); err != nil {
		t.Fatal(err)
	}
	want := int64(created.HighDateTime)<<32 | int64(created.LowDateTime)

	listed, found, err := listedCreation(uint32(child.Process.Pid))

	if err != nil || !found || listed != want {
		t.Errorf("the child is listed %v at %d, %v, want at %d", found, listed, err, want)
	}
}

func TestAProcessOpenedAsADebuggerIsWaitable(t *testing.T) {
	child, _ := startWaiting(t)

	process, err := openForExitDebugging(uint32(child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}

	if err := awaitExit(process, 10*time.Second); err != nil {
		t.Errorf("the exit was not seen: %v", err)
	}
}

func TestOnlyTheSCMSayingSoIsADeletedServiceGone(t *testing.T) {
	answers := []error{windows.ERROR_ACCESS_DENIED, nil, windows.ERROR_SERVICE_DOES_NOT_EXIST}
	asked := 0
	open := func() error {
		asked++
		return answers[asked-1]
	}

	if err := awaitGone(open, ManagerName, time.Now().Add(time.Minute), func(time.Duration) {}); err != nil {
		t.Fatalf("the deletion was not seen: %v", err)
	}
	if asked != 3 {
		t.Errorf("asked %d times, want three", asked)
	}
}

func TestAServiceTheSCMCannotOpenIsNotTakenForGone(t *testing.T) {
	open := func() error { return windows.ERROR_ACCESS_DENIED }

	if err := awaitGone(open, ManagerName, time.Now(), func(time.Duration) {}); err == nil {
		t.Error("a refusal to open was taken for the service gone")
	}
}
