// Package winsvc talks to the service control manager: the manager service, the
// per-tunnel services, and installation around them.
package winsvc

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/logging"
)

const (
	// ManagerName is what the application looks for and what `sc query` shows.
	ManagerName = "VerqisService"

	managerDisplayName = "Verqis"
	managerDescription = "Raises the Verqis tunnel and owns its routes and firewall rules."
)

// managerConfig starts the service with the machine: the unelevated application
// cannot start it, and the strict kill switch lives in this process. The MSI
// registers it the same way.
var managerConfig = mgr.Config{
	ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
	StartType:    mgr.StartAutomatic,
	ErrorControl: mgr.ErrorNormal,
	DisplayName:  managerDisplayName,
	Description:  managerDescription,
	SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
	Dependencies: managerDependencies,
}

// filteringEngine is a dependency: at boot the kill switch session cannot open
// before BFE runs.
const filteringEngine = "BFE"

var managerDependencies = []string{filteringEngine}

// recoveryActions apply only to a process that dies without reporting stopped.
// A reported failure such as a taken pipe is not restarted.
var recoveryActions = []mgr.RecoveryAction{
	{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	{Type: mgr.ServiceRestart, Delay: time.Minute},
}

// recoveryResetPeriod, in seconds, starts the recovery sequence over.
const recoveryResetPeriod = 3600

const stateTimeout = 20 * time.Second

// A stop that tells the SCM its progress is waited for past [stateTimeout], as
// long as its wait hints cover with [stopSlack] over each, up to [stopLimit].
const (
	stopLimit = 45 * time.Second
	stopSlack = 2 * time.Second
)

// How long a process may take to exit after its service stopped.
const exitTimeout = 10 * time.Second

// How long a deleted service may stay registered before it is a problem.
const deleteTimeout = 10 * time.Second

// Service-specific exit codes, explained by [Reason].
const (
	ExitPipeUnavailable uint32 = 1
	ExitStartFailed     uint32 = 2
	ExitFolderExposed   uint32 = 3
)

func Reason(code uint32) string {
	switch code {
	case ExitPipeUnavailable:
		return "the pipe is already taken — another copy of the service is running, " +
			"probably `verqis-service run` from a terminal"
	case ExitFolderExposed:
		return "its directory is open to accounts that are not administrators; " +
			"install the application under Program Files"
	default:
		return "it could not start; see the log in the service data directory"
	}
}

func InstallManager(executable string) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()

	service, err := manager.OpenService(ManagerName)
	if err == nil {
		defer service.Close()
		return start(service)
	}

	service, err = manager.CreateService(ManagerName, executable, managerConfig)
	if err != nil {
		return err
	}
	defer service.Close()
	return start(service)
}

// configurePauses space the checks of a registration the SCM refused to read or
// write. Past the last one the next start checks again.
var configurePauses = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute}

// EnsureConfigured repairs the service's registration at startup, since the MSI
// and upgrades bypass [Install]: crash recovery, automatic start and the BFE
// dependency. A refusal is retried after each of [configurePauses].
func EnsureConfigured() {
	keepConfigured(openOwnRegistration, configurePauses, time.Sleep)
}

// registration is what [EnsureConfigured] reads and writes of a service.
type registration interface {
	RecoveryActions() ([]mgr.RecoveryAction, error)
	ResetPeriod() (uint32, error)
	SetRecoveryActions(actions []mgr.RecoveryAction, resetPeriod uint32) error
	Config() (mgr.Config, error)
	UpdateConfig(config mgr.Config) error
}

func openOwnRegistration() (registration, func(), error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, nil, fmt.Errorf("the SCM could not be reached: %w", err)
	}
	service, err := manager.OpenService(ManagerName)
	if err != nil {
		_ = manager.Disconnect()
		return nil, nil, fmt.Errorf("the registration did not open: %w", err)
	}
	return service, func() {
		_ = service.Close()
		_ = manager.Disconnect()
	}, nil
}

func keepConfigured(open func() (registration, func(), error), pauses []time.Duration, sleep func(time.Duration)) {
	for attempt := 0; ; attempt++ {
		err := configureOnce(open)
		if err == nil {
			if attempt > 0 {
				logging.Printf("the service's registration is repaired")
			}
			return
		}
		if attempt == 0 {
			logging.Unexpected(logging.RegistrationUnrepaired, "the service's registration is not repaired: %v", err)
		}
		if attempt >= len(pauses) {
			logging.Printf("the service's registration is checked again at the next start: %v", err)
			return
		}
		logging.Printf("the service's registration is checked again in %v", pauses[attempt])
		sleep(pauses[attempt])
	}
}

func configureOnce(open func() (registration, func(), error)) error {
	service, done, err := open()
	if err != nil {
		return err
	}
	defer done()
	var failed []error
	if err := ensureComesBack(service); err != nil {
		failed = append(failed, fmt.Errorf("no restart after a crash: %w", err))
	}
	if err := ensureStartsAtBoot(service); err != nil {
		failed = append(failed, fmt.Errorf("no start with the machine: %w", err))
	}
	return errors.Join(failed...)
}

func ensureComesBack(service registration) error {
	registered, err := service.RecoveryActions()
	if err == nil && slices.Equal(registered, recoveryActions) {
		if period, err := service.ResetPeriod(); err == nil && period == recoveryResetPeriod {
			return nil
		}
	}
	return service.SetRecoveryActions(recoveryActions, recoveryResetPeriod)
}

func ensureStartsAtBoot(service registration) error {
	config, err := service.Config()
	if err != nil {
		return err
	}
	if config.StartType == mgr.StartAutomatic && dependsOnFilteringEngine(config.Dependencies) {
		return nil
	}
	config.StartType = mgr.StartAutomatic
	if !dependsOnFilteringEngine(config.Dependencies) {
		config.Dependencies = append(config.Dependencies, managerDependencies...)
	}
	return service.UpdateConfig(config)
}

func dependsOnFilteringEngine(dependencies []string) bool {
	for _, dependency := range dependencies {
		if strings.EqualFold(dependency, filteringEngine) {
			return true
		}
	}
	return false
}

// ManagerStartType is how the SCM starts this service, or "" when it does not say.
func ManagerStartType() string {
	manager, err := mgr.Connect()
	if err != nil {
		return ""
	}
	defer manager.Disconnect()

	service, err := manager.OpenService(ManagerName)
	if err != nil {
		return ""
	}
	defer service.Close()

	config, err := service.Config()
	if err != nil {
		return ""
	}
	switch config.StartType {
	case mgr.StartAutomatic:
		if config.DelayedAutoStart {
			return "automatic (delayed)"
		}
		return "automatic"
	case mgr.StartManual:
		return "manual"
	case mgr.StartDisabled:
		return "disabled"
	default:
		return ""
	}
}

// Disabled answers whether the SCM would refuse to start the service named [name].
func Disabled(name string) (disabled bool, err error) {
	err = withService(name, func(service *mgr.Service) error {
		config, err := service.Config()
		disabled = err == nil && config.StartType == mgr.StartDisabled
		return err
	})
	return disabled, err
}

// CreateAndStart replaces any leftover service of that name, registers a new
// one and asks the SCM to start it without waiting.
func CreateAndStart(name, displayName, executable string, arguments, dependencies []string) error {
	if err := StopAndDelete(name); err != nil {
		return err
	}

	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()

	service, err := manager.CreateService(name, executable, mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartManual,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  displayName,
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
		Dependencies: dependencies,
	}, arguments...)
	if err != nil {
		return err
	}
	defer service.Close()

	if err = service.Start(); err != nil {
		_ = service.Delete()
		return err
	}
	return nil
}

func StopAndDelete(name string) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()

	opened, err := manager.OpenService(name)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return err
	}
	service := reporting{opened}

	deadline := time.Now().Add(stateTimeout)
	process, err := processOf(service, service.Name, systemExitWays)
	if err != nil {
		service.Close()
		return fmt.Errorf("service %q was left registered: %w", name, err)
	}
	if process != nil {
		defer process.close()
	}
	if err := stopBeforeDelete(service, deadline, time.Sleep); err != nil {
		service.Close()
		return fmt.Errorf("service %q was left registered: %w", name, err)
	}
	err = service.Delete()
	service.Close()
	if err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return err
	}
	if process != nil {
		if exit := time.Now().Add(exitTimeout); exit.After(deadline) {
			deadline = exit
		}
		if err := process.await(deadline, time.Sleep); err != nil {
			return fmt.Errorf("service %q stopped: %w", name, err)
		}
	}
	return awaitGone(func() error {
		service, err := manager.OpenService(name)
		if err == nil {
			service.Close()
		}
		return err
	}, name, time.Now().Add(deleteTimeout), time.Sleep)
}

// exitWays are how [processOf] holds on to a process, tried in turn: an
// elevated administrator is not always granted SYNCHRONIZE on a LocalSystem
// process, and "Debug programs" can be taken from administrators by policy.
type exitWays struct {
	open          func(id uint32) (windows.Handle, error)
	openDebugging func(id uint32) (windows.Handle, error)
	// listed reads the creation time from the system's process list, which takes no access to the process.
	listed func(id uint32) (int64, bool, error)
}

var systemExitWays = exitWays{open: openForExit, openDebugging: openForExitDebugging, listed: listedCreation}

// processExit confirms that a process has exited, through a handle or, when
// none opened, by its creation time leaving the process list: a reused id
// comes back with another one.
type processExit struct {
	handle  windows.Handle
	id      uint32
	created int64
	listed  func(id uint32) (int64, bool, error)
}

func (p *processExit) close() {
	if p.handle != 0 {
		windows.CloseHandle(p.handle)
	}
}

func (p *processExit) await(deadline time.Time, sleep func(time.Duration)) error {
	if p.handle != 0 {
		return awaitExit(p.handle, time.Until(deadline))
	}
	for {
		created, listed, err := p.listed(p.id)
		if err == nil && (!listed || created != p.created) {
			return nil
		}
		if !time.Now().Before(deadline) {
			if err != nil {
				return fmt.Errorf("its process is not known to have exited: %w", err)
			}
			return errors.New("its process has not exited")
		}
		sleep(200 * time.Millisecond)
	}
}

// processOf holds on to the process of a running service for
// [processExit.await]: it reports stopped while its image still holds the
// files of its directory. Nil is no process.
func processOf(service queried, name string, ways exitWays) (*processExit, error) {
	status, err := service.Query()
	if err != nil {
		return nil, fmt.Errorf("its process is not known: %w", err)
	}
	id := status.ProcessId
	if id == 0 {
		return nil, nil
	}
	handle, err := ways.open(id)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		var debugErr error
		handle, debugErr = ways.openDebugging(id)
		err = errors.Join(err, debugErr)
		if debugErr == nil {
			err = nil
		}
	}
	if err == nil {
		return &processExit{handle: handle}, nil
	}
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil, nil
	}
	created, listed, listErr := ways.listed(id)
	if listErr != nil {
		return nil, fmt.Errorf("the exit of process %d of service %q cannot be waited for: %w",
			id, name, errors.Join(err, listErr))
	}
	if !listed {
		return nil, nil
	}
	return &processExit{id: id, created: created, listed: ways.listed}, nil
}

func openForExit(id uint32) (windows.Handle, error) {
	return windows.OpenProcess(windows.SYNCHRONIZE, false, id)
}

// openForExitDebugging opens with SeDebugPrivilege, which skips the process's
// DACL, enabled only in an impersonation token of a thread of its own.
func openForExitDebugging(id uint32) (windows.Handle, error) {
	type opened struct {
		handle windows.Handle
		err    error
	}
	result := make(chan opened, 1)
	go func() {
		// Never unlocked: the thread ends with the goroutine, impersonation and all.
		runtime.LockOSThread()
		handle, err := openImpersonatingDebugger(id)
		result <- opened{handle, err}
	}()
	answer := <-result
	return answer.handle, answer.err
}

func openImpersonatingDebugger(id uint32) (windows.Handle, error) {
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		return 0, fmt.Errorf("impersonating itself: %w", err)
	}
	defer windows.RevertToSelf()
	var token windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES, true, &token); err != nil {
		return 0, fmt.Errorf("opening its thread token: %w", err)
	}
	defer token.Close()
	privileges := windows.Tokenprivileges{PrivilegeCount: 1}
	privileges.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	name, err := windows.UTF16PtrFromString("SeDebugPrivilege")
	if err != nil {
		return 0, err
	}
	if err := windows.LookupPrivilegeValue(nil, name, &privileges.Privileges[0].Luid); err != nil {
		return 0, fmt.Errorf("looking up SeDebugPrivilege: %w", err)
	}
	// A privilege the token lacks is not an error here, the open is refused later.
	if err := windows.AdjustTokenPrivileges(token, false, &privileges, 0, nil, nil); err != nil {
		return 0, fmt.Errorf("enabling SeDebugPrivilege: %w", err)
	}
	return openForExit(id)
}

func listedCreation(id uint32) (int64, bool, error) {
	buffer := make([]byte, 512<<10)
	for attempt := 0; ; attempt++ {
		var needed uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation,
			unsafe.Pointer(&buffer[0]), uint32(len(buffer)), &needed)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) || attempt == 8 {
			return 0, false, fmt.Errorf("the process list did not read: %w", err)
		}
		buffer = make([]byte, max(int(needed), len(buffer))+64<<10)
	}
	for offset := 0; ; {
		entry := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Pointer(&buffer[offset]))
		if entry.UniqueProcessID == uintptr(id) {
			return entry.CreateTime, true, nil
		}
		if entry.NextEntryOffset == 0 {
			return 0, false, nil
		}
		offset += int(entry.NextEntryOffset)
	}
}

func awaitExit(process windows.Handle, timeout time.Duration) error {
	milliseconds := uint32(max(timeout, 0).Milliseconds())
	event, err := windows.WaitForSingleObject(process, milliseconds)
	if err != nil {
		return err
	}
	if event != windows.WAIT_OBJECT_0 {
		return errors.New("its process has not exited")
	}
	return nil
}

type queried interface {
	Query() (svc.Status, error)
}

// reporting answers the check point and the wait hint too, which mgr leaves out of a status.
type reporting struct{ *mgr.Service }

func (s reporting) Query() (svc.Status, error) {
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	err := windows.QueryServiceStatusEx(s.Handle, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed)
	if err != nil {
		return svc.Status{}, err
	}
	return svc.Status{
		State:                   svc.State(status.CurrentState),
		Accepts:                 svc.Accepted(status.ControlsAccepted),
		CheckPoint:              status.CheckPoint,
		WaitHint:                status.WaitHint,
		ProcessId:               status.ProcessId,
		Win32ExitCode:           status.Win32ExitCode,
		ServiceSpecificExitCode: status.ServiceSpecificExitCode,
	}, nil
}

// stopWait is how long a stop is waited for. Each new check point moves the
// deadline, so one that hangs is given up on when its last hint runs out.
type stopWait struct {
	deadline, limit time.Time
	told            bool
	checkPoint      uint32
}

func (w *stopWait) over(status svc.Status) bool {
	now := time.Now()
	if status.State == svc.StopPending && status.WaitHint > 0 && (!w.told || status.CheckPoint != w.checkPoint) {
		if !w.told {
			w.limit = now.Add(stopLimit)
		}
		w.told, w.checkPoint = true, status.CheckPoint
		promised := now.Add(time.Duration(status.WaitHint)*time.Millisecond + stopSlack)
		if promised.After(w.limit) {
			promised = w.limit
		}
		if promised.After(w.deadline) {
			w.deadline = promised
		}
	}
	return !now.Before(w.deadline)
}

func awaitStopped(service queried, name string, sleep func(time.Duration)) error {
	wait := stopWait{deadline: time.Now().Add(stateTimeout)}
	for {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
		if wait.over(status) {
			return fmt.Errorf("service %q is still not %s", name, stateName(svc.Stopped))
		}
		sleep(200 * time.Millisecond)
	}
}

// controllable is what [stopBeforeDelete] asks of a service.
type controllable interface {
	queried
	Control(command svc.Cmd) (svc.Status, error)
}

type startable interface {
	queried
	Start(args ...string) error
}

// stopBeforeDelete asks [service] to stop until it has, past [deadline] only while the stop tells of its progress.
// One still starting refuses the control, and deleting it then only marks it: its process would finish the start and
// keep its adapter and routes. One that dies on the control breaks the pipe, and only its state tells the outcome.
func stopBeforeDelete(service controllable, deadline time.Time, sleep func(time.Duration)) error {
	wait := stopWait{deadline: deadline}
	for {
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Stopped:
			return nil
		case svc.StopPending:
		default:
			_, err := service.Control(svc.Stop)
			starting := status.State == svc.StartPending && errors.Is(err, windows.ERROR_INVALID_SERVICE_CONTROL)
			if err != nil && !starting && !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) &&
				!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) && !errors.Is(err, windows.ERROR_BROKEN_PIPE) {
				return err
			}
		}
		if wait.over(status) {
			return fmt.Errorf("it did not stop, state %d", status.State)
		}
		sleep(200 * time.Millisecond)
	}
}

// awaitGone waits out a deleted service that lingers until its last handle
// closes. Only the SCM saying there is no such service counts as gone, any other
// failure of [open] is retried.
func awaitGone(open func() error, name string, deadline time.Time, sleep func(time.Duration)) error {
	for {
		err := open()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		if !time.Now().Before(deadline) {
			if err != nil {
				return fmt.Errorf("service %q is not known to be gone after being deleted: %w", name, err)
			}
			return fmt.Errorf("service %q is still registered after being deleted", name)
		}
		sleep(200 * time.Millisecond)
	}
}

// Watcher polls a service over one SCM handle instead of reconnecting for every
// reading.
type Watcher struct {
	name    string
	manager *mgr.Mgr
	service *mgr.Service
}

// Watch opens nothing yet: a service the SCM is still registering would fail
// the open.
func Watch(name string) *Watcher { return &Watcher{name: name} }

// Status includes the exit codes, and reopens the handle once before reporting a
// failure.
func (w *Watcher) Status() (svc.Status, error) {
	if w.service != nil {
		status, err := w.service.Query()
		if err == nil {
			return status, nil
		}
		w.Close()
	}
	if err := w.open(); err != nil {
		return svc.Status{}, err
	}
	return w.service.Query()
}

func (w *Watcher) Close() {
	if w.service != nil {
		w.service.Close()
		w.service = nil
	}
	if w.manager != nil {
		w.manager.Disconnect()
		w.manager = nil
	}
}

func (w *Watcher) open() error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	service, err := manager.OpenService(w.name)
	if err != nil {
		manager.Disconnect()
		return err
	}
	w.manager, w.service = manager, service
	return nil
}

// Start starts the named service unless it is running, and waits until it is.
func Start(name string) error {
	return withService(name, start)
}

// Stop stops the named service and waits for its process to exit: a service reports
// stopped before the handles it held are closed.
func Stop(name string) error {
	return withService(name, func(opened *mgr.Service) error {
		service := reporting{opened}
		deadline := time.Now().Add(stateTimeout)
		process, err := processOf(service, name, systemExitWays)
		if err != nil {
			return fmt.Errorf("stopping %s: %w", name, err)
		}
		if process != nil {
			defer process.close()
		}
		if err := stopBeforeDelete(service, deadline, time.Sleep); err != nil {
			return fmt.Errorf("stopping %s: %w", name, err)
		}
		if process == nil {
			return nil
		}
		if err := process.await(time.Now().Add(exitTimeout), time.Sleep); err != nil {
			return fmt.Errorf("stopping %s: %w", name, err)
		}
		return nil
	})
}

func StartType(name string) (startType uint32, err error) {
	err = withService(name, func(service *mgr.Service) error {
		config, err := service.Config()
		startType = config.StartType
		return err
	})
	return startType, err
}

// SetStartType leaves the rest of the registration as it is, unlike UpdateConfig.
func SetStartType(name string, startType uint32) error {
	return withService(name, func(service *mgr.Service) error {
		return windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, startType,
			windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil)
	})
}

// Restart stops the named service and starts it again, which is what releases
// a handle a dead process left open in a driver.
func Restart(name string) error {
	return withService(name, func(service *mgr.Service) error {
		if _, err := service.Control(svc.Stop); err != nil &&
			!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stopping %s: %w", name, err)
		}
		if err := awaitState(service, service.Name, svc.Stopped, false, time.Sleep); err != nil {
			return err
		}
		return start(service)
	})
}

func withService(name string, act func(*mgr.Service) error) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(name)
	if err != nil {
		return err
	}
	defer service.Close()
	return act(service)
}

func start(service *mgr.Service) error {
	return startAndWait(service, service.Name, time.Sleep)
}

// startOnceStopped is [startAndWait] for a service that may still be stopping, which refuses a start.
func startOnceStopped(service startable, name string, sleep func(time.Duration)) error {
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State == svc.StopPending {
		if err := awaitStopped(service, name, sleep); err != nil {
			return err
		}
	}
	return startAndWait(service, name, sleep)
}

// startAndWait waits out a start someone else began instead of taking it for
// done: it can still end in Stopped.
func startAndWait(service startable, name string, sleep func(time.Duration)) error {
	status, err := service.Query()
	if err != nil {
		return err
	}
	switch status.State {
	case svc.Running:
		return nil
	case svc.StartPending:
		return awaitState(service, name, svc.Running, true, sleep)
	}
	if err = service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return awaitState(service, name, svc.Running, false, sleep)
}

// awaitState returns early when a starting service reports Stopped, with the
// reason from its exit code. Right after asking for a start the SCM can still
// report the Stopped before it, unless the start was already [seenStarting].
func awaitState(service queried, name string, want svc.State, seenStarting bool, sleep func(time.Duration)) error {
	deadline := time.Now().Add(stateTimeout)
	for attempt := 0; time.Now().Before(deadline); attempt++ {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == want {
			return nil
		}
		if (attempt > 0 || seenStarting) && want == svc.Running && status.State == svc.Stopped {
			return exitError(name, status)
		}
		sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("service %q is still not %s", name, stateName(want))
}

func exitError(name string, status svc.Status) error {
	if status.ServiceSpecificExitCode != 0 {
		return fmt.Errorf(
			"service %q stopped: %s",
			name,
			Reason(status.ServiceSpecificExitCode),
		)
	}
	return fmt.Errorf("service %q stopped with code %d", name, status.Win32ExitCode)
}

func stateName(state svc.State) string {
	switch state {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	default:
		return fmt.Sprintf("in state %d", state)
	}
}
