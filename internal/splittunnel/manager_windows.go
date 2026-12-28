package splittunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/logging"
	"verqis-service/internal/retry"
	"verqis-service/internal/route"
)

// driverControl is what the manager asks of the driver, so a test can answer it.
type driverControl interface {
	State() (State, error)
	Reset() error
	initialize() error
	RegisterProcesses(processes []Process) error
	RegisterAddresses(addresses Addresses) error
	SetApplications(devicePaths []string) error
	ClearConfiguration() error
	SplitsProcess(id uint32) (bool, error)
	Close() error
}

// Manager owns the driver for the manager process.
type Manager struct {
	// RefreshSnapshot re-registers the process tree on every apply. Off, the driver tracks process creation itself.
	RefreshSnapshot bool

	// OnFoldersMoved reports that the programs in a chosen folder changed. Called without the manager's lock.
	OnFoldersMoved func()

	directory string

	// takeover keeps one exchange of the driver with the original client at a time.
	takeover     sync.Mutex
	originalPath string

	mutex  sync.Mutex
	driver driverControl

	// applied is set by an accepted policy and cleared only by an accepted clear.
	applied bool

	// unconfirmed marks a list handed to the driver that it was not seen to run.
	unconfirmed bool

	// lost marks a policy the driver dropped from outside, kept apart from [applied].
	lost bool

	// rejected are the chosen paths the last policy could not name to the driver.
	rejected []string

	// addresses and devicePaths are those of the policy [applied] says is in.
	addresses   Addresses
	devicePaths []string

	// seen is the last pair a session's policy was built from, for [Addresses.throughOutage].
	seen Addresses

	// chosenBy and blockedBy map a lowercase device path to the entry that named it, in the policy and in the app block.
	chosenBy  map[string]string
	blockedBy map[string]string

	// session: a tunnel's policy is in, and the kill switch's [standby] waits.
	session bool
	standby []string

	// sessionPaths are the session's list as the client spelled it, blockedPaths the app block's.
	sessionPaths []string
	blockedPaths []string

	folders folderState

	// held: the driver accepted [standby] itself, not just some policy before.
	held bool

	// unread counts consecutive failed reads of the driver's state while a policy is in.
	unread int

	// clearing retries a refused clear: the tunnel is already down.
	clearing retry.Paced
}

const (
	firstClearRetry = time.Second
	lastClearRetry  = time.Minute
)

// nowhere is where a policy with no network to name rebinds the programs' sockets: no
// interface holds TEST-NET-1, so nothing they or their children open leaves.
var nowhere = netip.MustParseAddr("192.0.2.1")

// unreadableReads in a row mark the policy lost: one failed read proves
// nothing, but a policy nobody can see is not one to vouch for.
const unreadableReads = 3

func NewManager(executable string) *Manager {
	return &Manager{directory: filepath.Dir(executable)}
}

// Status answers from one SCM connection without touching the driver.
func (m *Manager) Status() Status {
	services, err := mgr.Connect()
	if err != nil {
		return Status{Reason: ReasonNoAccess}
	}
	defer services.Disconnect()

	if reason := conflictOn(services); reason != ReasonNone {
		return Status{Reason: reason}
	}
	installed, err := serviceInstalledOn(services)
	if err != nil {
		return Status{Reason: ReasonNoAccess}
	}

	m.mutex.Lock()
	defer m.mutex.Unlock()
	return Status{
		Installed: installed, Active: m.activeLocked(), Folders: slices.Clone(m.folders.reports),
		Returnable: m.originalReturnable(services),
	}
}

// activeLocked asks the driver: one reset or stopped from outside holds no policy.
func (m *Manager) activeLocked() bool {
	if m.driver == nil || !m.applied {
		return false
	}
	state, err := m.driver.State()
	if err != nil {
		m.unread++
		if m.unread == unreadableReads {
			logging.Unexpected(logging.SplitStateUnreadable,
				"split tunnel: the driver's state could not be read %d times in a row: %v", m.unread, err)
			m.lost = true
		}
		return false
	}
	m.unread = 0
	if state != StateRunning {
		logging.Printf("split tunnel: the driver is %s, its policy is gone", state)
		m.applied = false
		m.unconfirmed = false
		m.lost = true
		return false
	}
	return true
}

// Lost answers whether a policy this manager put in has gone from the driver.
// An accepted apply or clear forgets it.
func (m *Manager) Lost() bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.activeLocked()
	return m.lost
}

// Install registers the kernel service, only after the user agreed to it.
func (m *Manager) Install() error {
	if reason := Conflict(); reason != ReasonNone {
		return fmt.Errorf("%w: %s", ErrTaken, reason)
	}
	if err := EnsureSublayers(); err != nil {
		return err
	}
	return InstallService(m.directory)
}

// Uninstall removes the driver, and the sublayers no other product still fills.
func (m *Manager) Uninstall() error {
	m.Release()
	if err := RemoveService(); err != nil {
		return err
	}
	RemoveSublayers()
	return nil
}

// Apply puts a policy into the driver. Called when a tunnel reports connected,
// and again whenever the network under it changes.
func (m *Manager) Apply(plan Plan) error {
	if !plan.wanted() {
		m.Clear()
		return nil
	}
	if reason := Conflict(); reason != ReasonNone {
		return fmt.Errorf("%w: %s", ErrTaken, reason)
	}

	// Another product may have removed the sublayers, and the driver needs them to initialize.
	if err := EnsureSublayers(); err != nil {
		return err
	}

	m.mutex.Lock()
	defer m.mutex.Unlock()

	if m.driver == nil {
		driver, err := Open(m.directory)
		if err != nil {
			return err
		}
		m.driver = driver
	}

	if err := m.seed(); err != nil {
		return err
	}

	addresses, err := Resolve(plan.TunnelLUID)
	if err != nil {
		return err
	}
	addresses = addresses.throughOutage(m.seen)
	m.seen = addresses
	if plan.Mode == ModeInclude {
		addresses = addresses.Inverted()
	}
	// A new list makes the driver weigh every process again, so an unchanged policy is not re-sent.
	m.sessionPaths = slices.Clone(plan.Paths)
	m.watchFoldersLocked()
	if m.holdsLocked(addresses, plan.Paths) {
		return nil
	}
	m.session = true
	m.held = false
	rejected, err := m.configureLocked(addresses, plan.Paths)
	m.rejected = rejected
	if err != nil {
		return err
	}
	logging.Printf("split tunnel: %s mode with %d applications", plan.Mode, len(plan.Paths)-len(rejected))
	return nil
}

// Chosen answers which entry of the session's list in the driver names [program].
func (m *Manager) Chosen(program string) Membership {
	device, err := devicePath(program)
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if err != nil || !m.session || m.held || !m.activeLocked() {
		return Membership{}
	}
	return Membership{Entry: m.chosenBy[strings.ToLower(device)], InForce: true}
}

// Blocked is [Manager.Chosen] for the list the app block was last given.
func (m *Manager) Blocked(program string) Membership {
	device, err := devicePath(program)
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if err != nil || len(m.blockedPaths) == 0 {
		return Membership{}
	}
	return Membership{Entry: m.blockedBy[strings.ToLower(device)], InForce: true}
}

// Track keeps the chosen programs of a strict kill switch, and everything they
// start, rebound to [nowhere] while no session's policy is in. An empty list
// ends it.
func (m *Manager) Track(paths []string) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if slices.Equal(m.standby, paths) && (m.session || m.standingLocked()) {
		return nil
	}
	m.standby = slices.Clone(paths)
	m.watchFoldersLocked()
	if m.session {
		return nil
	}
	if len(paths) == 0 {
		m.clearLocked()
		return nil
	}
	return m.holdStandbyLocked()
}

// standingLocked answers whether the driver holds what [standby] asks for.
func (m *Manager) standingLocked() bool {
	if len(m.standby) == 0 {
		return m.emptyLocked()
	}
	return m.held && m.activeLocked()
}

func (m *Manager) emptyLocked() bool {
	return m.driver == nil || !m.applied && !m.unconfirmed
}

// Holds answers whether what [paths] start is held while no session is in.
// A session holds them by its routes.
func (m *Manager) Holds(paths []string) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if !slices.Equal(m.standby, paths) {
		return false
	}
	return m.session || m.standingLocked()
}

func (m *Manager) holdStandbyLocked() error {
	m.held = false
	if reason := Conflict(); reason != ReasonNone {
		return fmt.Errorf("%w: %s", ErrTaken, reason)
	}
	if err := EnsureSublayers(); err != nil {
		return err
	}
	if m.driver == nil {
		driver, err := Open(m.directory)
		if err != nil {
			return err
		}
		m.driver = driver
	}
	if err := m.seed(); err != nil {
		return err
	}
	physical, err := Resolve(0)
	if err != nil {
		return err
	}
	if !physical.InternetV4.IsValid() {
		return fmt.Errorf("no way out to hold the programs off: %w", route.ErrNoGateway)
	}
	return m.installStandbyLocked(Addresses{TunnelV4: physical.InternetV4, InternetV4: nowhere, TunnelV6: physical.InternetV6})
}

func (m *Manager) installStandbyLocked(addresses Addresses) error {
	m.held = false
	rejected, err := m.configureLocked(addresses, m.standby)
	if err != nil {
		return err
	}
	m.held = true
	logging.Printf("split tunnel: the kill switch holds %d chosen programs and what they start",
		len(m.standby)-len(rejected))
	return nil
}

// holdsLocked answers whether the session's policy in the running driver is
// already this one. Other entries may name the same programs, so what is told
// of them is brought up to date.
func (m *Manager) holdsLocked(addresses Addresses, chosen []string) bool {
	if !m.session || m.held || m.addresses != addresses {
		return false
	}
	named := m.namesLocked(chosen)
	if !slices.Equal(m.devicePaths, named.devices) || !m.activeLocked() {
		return false
	}
	m.rejected, m.chosenBy, m.folders.reports = named.rejected, named.chosen, named.folders
	return true
}

// configureLocked hands the driver one policy and answers the paths it could
// not name.
func (m *Manager) configureLocked(addresses Addresses, chosen []string) ([]string, error) {
	named := m.namesLocked(chosen)
	paths, rejected := named.devices, named.rejected
	if len(paths) == 0 {
		return rejected, fmt.Errorf("%w: none of the %d chosen paths converted",
			ErrNoApplications, len(chosen))
	}
	if err := m.driver.RegisterAddresses(addresses); err != nil {
		return nil, fmt.Errorf("registering addresses: %w", err)
	}
	// A call given up on may still reach the driver.
	m.unconfirmed = true
	if err := m.driver.SetApplications(paths); err != nil {
		m.putAddressesBackLocked()
		return rejected, fmt.Errorf("setting the application list: %w", err)
	}
	state, err := m.driver.State()
	if err != nil {
		return rejected, err
	}
	if state != StateRunning {
		return rejected, fmt.Errorf("%w: %s after a configuration was accepted", ErrBadState, state)
	}
	m.applied = true
	m.unconfirmed = false
	m.lost = false
	m.unread = 0
	m.addresses = addresses
	m.devicePaths = paths
	m.chosenBy = named.chosen
	m.folders.reports = named.folders
	return rejected, nil
}

// putAddressesBackLocked undoes the first of the two calls a policy takes: the
// driver has no way to take both as one.
func (m *Manager) putAddressesBackLocked() {
	if !m.applied {
		if err := m.driver.ClearConfiguration(); err != nil {
			logging.Printf("split tunnel: the addresses of a refused list stayed: %v", err)
			return
		}
		m.unconfirmed = false
		return
	}
	if err := m.driver.RegisterAddresses(m.addresses); err != nil {
		logging.Printf("split tunnel: the addresses of the policy in force did not come back: %v", err)
	}
}

// Clear ends the session's policy: the kill switch's standby takes its place,
// or the driver goes back to passive mode without unloading.
func (m *Manager) Clear() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.session = false
	m.sessionPaths = nil
	m.watchFoldersLocked()
	if len(m.standby) == 0 {
		m.clearLocked()
		return
	}
	m.rejected = nil
	if err := m.holdStandbyLocked(); err != nil {
		logging.Printf("split tunnel: what the kill switch's chosen programs start is not held: %v", err)
	}
}

// Reset clears what an earlier run left in the driver, only if it is already
// loaded. An initialized driver counts: it queues process events until someone
// registers the tree.
func (m *Manager) Reset() {
	handle, err := openDevice()
	if err != nil {
		return
	}
	driver := newBoundedDriver(&Driver{handle: handle})
	defer driver.Close()

	state, err := driver.State()
	if err != nil || state < StateInitialized {
		return
	}
	logging.Printf("split tunnel: the driver is %s from an earlier run, resetting", state)
	if err = driver.Reset(); err != nil {
		logging.Printf("split tunnel: the leftover configuration stayed: %v", err)
	}
}

// Release closes the handle, the kernel service stays registered.
func (m *Manager) Release() {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	m.session = false
	m.standby = nil
	m.sessionPaths = nil
	m.watchFoldersLocked()
	m.clearLocked()
	if m.driver != nil {
		m.driver.Close()
		m.driver = nil
	}
	m.applied = false
	m.unconfirmed = false
}

func (m *Manager) Rejected() []string {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return slices.Clone(m.rejected)
}

// Tracked answers which of [paths] the driver carries now. A path not running
// and one the driver does not split are both absent.
func (m *Manager) Tracked(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}

	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.driver == nil || !m.applied {
		return nil
	}

	wanted := m.namesLocked(paths).chosen
	if len(wanted) == 0 {
		return nil
	}

	names := make(map[string]bool, len(wanted))
	for device := range wanted {
		names[strings.ToLower(filepath.Base(device))] = true
	}
	processes, err := SnapshotNamed(names)
	if err != nil {
		return nil
	}

	tracked := make([]string, 0, len(wanted))
	seen := make(map[string]bool, len(wanted))
	for _, process := range processes {
		path, chosen := wanted[strings.ToLower(process.DevicePath)]
		if !chosen || seen[path] {
			continue
		}
		split, err := m.driver.SplitsProcess(process.ID)
		if err != nil {
			logging.Printf("split tunnel: the driver did not answer for process %d: %v", process.ID, err)
			break
		}
		if split {
			seen[path] = true
			tracked = append(tracked, path)
		}
	}
	return tracked
}

// seed registers the process tree, which the driver accepts only when
// initialized, so a rebuild needs a reset first.
func (m *Manager) seed() error {
	state, err := m.driver.State()
	if err != nil {
		return err
	}

	if m.RefreshSnapshot && state > StateInitialized {
		logging.Printf("split tunnel: rebuilding the process snapshot")
		if err = m.driver.Reset(); err != nil {
			return err
		}
		if err = m.driver.initialize(); err != nil {
			return err
		}
		state = StateInitialized
	}
	if state < StateInitialized {
		if err = m.driver.initialize(); err != nil {
			return err
		}
		state = StateInitialized
	}
	if state != StateInitialized {
		return nil
	}

	if err = m.register(); err != nil {
		// Left initialized, the driver queues every process event in paged pool until reboot.
		if resetErr := m.driver.Reset(); resetErr != nil {
			logging.Printf("split tunnel: the driver stayed initialized: %v", resetErr)
		}
		return err
	}
	return nil
}

func (m *Manager) register() error {
	processes, err := Snapshot()
	if err != nil {
		return err
	}
	if err = m.driver.RegisterProcesses(processes); err != nil {
		return fmt.Errorf("registering the process tree: %w", err)
	}
	state, err := m.driver.State()
	if err != nil {
		return err
	}
	if state == StateInitialized {
		return fmt.Errorf("%w: still initialized after the process tree", ErrBadState)
	}
	return nil
}

func (m *Manager) clearLocked() {
	m.rejected = nil
	m.folders.reports = nil
	m.lost = false
	m.unread = 0
	m.held = false
	if m.emptyLocked() {
		m.applied = false
		m.unconfirmed = false
		return
	}
	if err := m.driver.ClearConfiguration(); err != nil && !errors.Is(err, ErrNotInstalled) {
		wait := m.retryClearLocked()
		logging.Unexpected(logging.SplitConfigStuck,
			"split tunnel: could not clear the configuration, trying again in %s: %v", wait, err)
		return
	}
	m.applied = false
	m.unconfirmed = false
	m.clearing.Settled()
}

// retryClearLocked has a refused clear tried again unless a policy wanted since
// stands in the driver by then.
func (m *Manager) retryClearLocked() time.Duration {
	return m.clearing.After(firstClearRetry, lastClearRetry, func() {
		m.mutex.Lock()
		defer m.mutex.Unlock()
		m.clearing.Started()
		if m.session || len(m.standby) > 0 || m.emptyLocked() {
			return
		}
		if state, err := m.driver.State(); err == nil && state != StateRunning {
			m.applied = false
			m.unconfirmed = false
			m.clearing.Settled()
			return
		}
		m.clearLocked()
	})
}
