package splittunnel

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"verqis-service/internal/logging"
	"verqis-service/internal/route"
)

// ReasonUnsupportedKernel: no cgroup v2 at /sys/fs/cgroup, or a kernel that
// will not load the marking program.
const ReasonUnsupportedKernel Reason = "unsupported_kernel"

var errUnsupportedKernel = errors.New("the kernel cannot split by application: no cgroup v2 or no BPF")

var errUnfollowed = errors.New("a chosen program cannot be followed")

// Manager splits by application on Linux: the chosen programs run in a cgroup
// whose sockets a BPF program marks, and routing and the kill switch go by the mark.
// Nothing is installed, so Install and Uninstall only answer whether the kernel can.
type Manager struct {
	mutex sync.Mutex

	group   *group
	mark    uint32
	watcher *execWatcher

	// chosen are the plan's paths with links resolved, mapped to the client's spelling, folders likewise.
	chosen   map[string]string
	folders  map[string]string
	reports  []Folder
	rejected []string

	// unwatched are the chosen programs whose file systems a re-raised watcher could not mark.
	unwatched map[string]struct{}

	// session: a tunnel's policy is in, and the kill switch's [standby] waits.
	session bool
	standby []string

	// blocked holds the programs kept off the network, heard by the same watcher.
	blocked        *group
	blockedPaths   map[string]string
	blockedFolders map[string]string

	// spared are never taken from a folder, resolved: the client's own programs.
	spared map[string]bool

	// raising is the next try at a watcher that could not be raised again.
	raising    *time.Timer
	raiseDelay time.Duration
}

func NewManager(string) *Manager { return &Manager{} }

var (
	kernelOnce    sync.Once
	kernelCapable bool
)

// kernelCan loads the program once to learn whether the kernel takes it.
func kernelCan() bool {
	kernelOnce.Do(func() {
		if !cgroup2Mounted() {
			return
		}
		program, err := loadMarkProgram(route.ExcludedMark)
		if err != nil {
			logging.Printf("split tunnel: the kernel refuses the marking program: %v", err)
			return
		}
		unix.Close(program)
		kernelCapable = true
	})
	return kernelCapable
}

// Lost is a Windows driver's: the cgroup's programs here belong to this process.
func (m *Manager) Lost() bool { return false }

func (m *Manager) Status() Status {
	if !kernelCan() {
		return Status{Reason: ReasonUnsupportedKernel}
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return Status{
		Installed: true,
		Active:    m.group != nil,
		Partial:   m.group != nil && (m.watcher == nil || len(m.unwatched) > 0),
		Folders:   slices.Clone(m.reports),
	}
}

func (m *Manager) Install() error {
	if !kernelCan() {
		return errUnsupportedKernel
	}
	return nil
}

// The driver to share with the original client is Windows's.
func (m *Manager) KeepOriginalAt(string)       {}
func (m *Manager) TakeFromOriginal(bool) error { return errors.ErrUnsupported }
func (m *Manager) GiveBackToOriginal() error   { return errors.ErrUnsupported }

func (m *Manager) Uninstall() error {
	m.Release()
	return nil
}

// Apply runs when a tunnel's adapter appears and whenever the network under it settles.
// Each call catches up with programs started meanwhile.
func (m *Manager) Apply(plan Plan) error {
	if !plan.wanted() {
		m.Clear()
		return nil
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.session = true
	rejected, err := m.applyLocked(plan.Mode, plan.Paths)
	m.rejected = rejected
	return err
}

// Track keeps the chosen programs of a strict kill switch marked while no session
// is. A session's policy comes first, an empty list ends the tracking, and a list
// followed only in part is refused.
func (m *Manager) Track(paths []string) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.standby = slices.Clone(paths)
	if m.session {
		return nil
	}
	if len(paths) == 0 {
		m.clearLocked()
		return nil
	}
	rejected, err := m.applyLocked(ModeInclude, paths)
	if err == nil && len(rejected) > 0 {
		err = fmt.Errorf("%w: %d of the %d programs", errUnfollowed, len(rejected), len(paths))
	}
	return err
}

// applyLocked answers the paths it could not name.
func (m *Manager) applyLocked(mode Mode, paths []string) ([]string, error) {
	if !kernelCan() {
		return nil, errUnsupportedKernel
	}
	mark := uint32(route.ExcludedMark)
	if mode == ModeInclude {
		mark = route.ChosenMark
	}

	chosen := map[string]string{}
	folders := map[string]string{}
	var reports []Folder
	var rejected []string
	for _, path := range paths {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			rejected = append(rejected, path)
			continue
		}
		if IsFolder(path) {
			folders[resolved] = path
			reports = append(reports, Folder{Path: path, Programs: countPrograms(resolved)})
			continue
		}
		chosen[resolved] = path
	}
	if len(chosen) == 0 && len(folders) == 0 {
		m.clearLocked()
		return rejected, ErrNoApplications
	}
	if m.group != nil && m.mark != mark {
		m.clearLocked()
	}
	if m.group == nil {
		group, err := openGroup(groupName, mark)
		if err != nil {
			return rejected, err
		}
		m.group, m.mark = group, mark
	}
	m.chosen, m.folders, m.reports = chosen, folders, reports
	if err := m.watchLocked(); err != nil {
		m.clearLocked()
		return rejected, err
	}
	m.unwatched = nil
	for _, kept := range []map[string]string{m.chosen, m.folders} {
		for resolved, path := range kept {
			if err := m.watcher.watch(m.directoryOf(resolved)); err != nil {
				delete(kept, resolved)
				rejected = append(rejected, path)
			}
		}
	}
	if len(m.chosen) == 0 && len(m.folders) == 0 {
		m.clearLocked()
		return rejected, ErrNoApplications
	}
	m.trimMarksLocked()

	// A program the list no longer names leaves the group, or its next socket keeps the mark.
	wanted := withDescendants(processes(), m.isChosen)
	moved := 0
	for _, id := range wanted {
		if m.moveChosenLocked(id) {
			moved++
		}
	}
	left := m.group.keep(wanted)
	logging.Printf("split tunnel: %d programs and %d folders chosen, %d processes moved in, %d moved out",
		len(m.chosen), len(m.folders), moved, left)
	return rejected, nil
}

// moveChosenLocked moves [pid] into the split's group, unless the block holds it.
func (m *Manager) moveChosenLocked(pid int) (moved bool) {
	origin, _ := cgroupOf(pid)
	if m.blocked != nil && m.blocked.is(origin) {
		return false
	}
	return m.group.moveFrom(origin, pid) == nil
}

func (m *Manager) isChosen(process linuxProcess) bool {
	return slices.ContainsFunc(process.programs, func(program string) bool {
		_, ok := m.chosenEntry(program)
		return ok
	})
}

// chosenEntry answers the entry that names [program], by its path or by a
// folder it lies under.
func (m *Manager) chosenEntry(program string) (string, bool) {
	return m.entryOf(program, m.chosen, m.folders)
}

func (m *Manager) entryOf(program string, files, folders map[string]string) (string, bool) {
	if entry, ok := files[program]; ok {
		return entry, true
	}
	if m.spared[program] {
		return "", false
	}
	for folder, entry := range folders {
		if strings.HasPrefix(program, folder+"/") || folder == "/" {
			return entry, true
		}
	}
	return "", false
}

// Chosen answers which entry of the session's list in force names [program]. A list
// whose program starts unheard is not in force for it.
func (m *Manager) Chosen(program string) Membership {
	resolved := resolvedPath(program)
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if !m.session || m.group == nil || m.watcher == nil {
		return Membership{}
	}
	entry, _ := m.chosenEntry(resolved)
	for unheard := range m.unwatched {
		if entry != "" && (m.chosen[unheard] == entry || m.folders[unheard] == entry) {
			return Membership{}
		}
	}
	return Membership{Entry: entry, InForce: true}
}

// Blocked is [Manager.Chosen] for the programs kept off the network.
func (m *Manager) Blocked(program string) Membership {
	resolved := resolvedPath(program)
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.blocked == nil || m.watcher == nil {
		return Membership{}
	}
	entry, _ := m.entryOf(resolved, m.blockedPaths, m.blockedFolders)
	return Membership{Entry: entry, InForce: true}
}

// resolvedPath is [program] itself where the file is gone.
func resolvedPath(program string) string {
	if resolved, err := filepath.EvalSymlinks(program); err == nil {
		return resolved
	}
	return program
}

// SpareFromFolders keeps [programs], the client's own, out of every folder a list names,
// so the client never loses the network it reaches the servers through.
func (m *Manager) SpareFromFolders(programs []string) {
	spared := map[string]bool{}
	for _, program := range programs {
		if resolved, err := filepath.EvalSymlinks(program); err == nil {
			spared[resolved] = true
		}
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.spared = spared
}

// startWatcher is [watchExecs], replaced by a test.
var startWatcher = watchExecs

const (
	raiseFirst = time.Second
	raiseLast  = 30 * time.Second
)

func (m *Manager) watchLocked() error {
	if m.watcher != nil {
		return nil
	}
	watcher, err := startWatcher(execEvents{started: m.started, missed: m.missed, ended: m.watcherEnded})
	if err != nil {
		return fmt.Errorf("programs starting cannot be watched: %w", err)
	}
	m.watcher = watcher
	return nil
}

func (m *Manager) started(pid int, path string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	// A process gone already has nothing left to move.
	if _, ok := m.entryOf(path, m.blockedPaths, m.blockedFolders); ok && m.blocked != nil {
		_ = m.blocked.move(pid)
		return
	}
	if m.group == nil {
		return
	}
	if _, ok := m.chosenEntry(path); ok {
		m.moveChosenLocked(pid)
	}
}

// missed catches up with the starts a full queue dropped.
func (m *Manager) missed() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	logging.Printf("split tunnel: the queue of programs starting overflowed, the running ones are read again")
	m.sweepLocked()
}

func (m *Manager) watcherEnded(watcher *execWatcher, err error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.watcher != watcher {
		return
	}
	watcher.close()
	m.watcher = nil
	m.raiseLocked()
}

func (m *Manager) raiseAgain() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.raising = nil
	m.raiseLocked()
}

// raiseLocked raises another watcher for the lists in force and catches up with what
// started without one. A watcher that cannot be raised is retried with a growing delay.
func (m *Manager) raiseLocked() {
	if m.raising != nil {
		m.raising.Stop()
		m.raising = nil
	}
	if m.watcher != nil || m.group == nil && m.blocked == nil {
		m.raiseDelay = 0
		return
	}
	if err := m.watchLocked(); err != nil {
		m.raiseDelay = min(max(2*m.raiseDelay, raiseFirst), raiseLast)
		logging.Printf("split tunnel: %v; trying again in %v", err, m.raiseDelay)
		m.raising = time.AfterFunc(m.raiseDelay, m.raiseAgain)
		return
	}
	m.raiseDelay = 0
	m.unwatched = nil
	for _, paths := range []map[string]string{m.chosen, m.folders, m.blockedPaths, m.blockedFolders} {
		for resolved := range paths {
			if err := m.watcher.watch(m.directoryOf(resolved)); err != nil {
				logging.Printf("split tunnel: a program's file system is no longer watched: %v", err)
				_, file := m.chosen[resolved]
				_, folder := m.folders[resolved]
				if file || folder {
					if m.unwatched == nil {
						m.unwatched = map[string]struct{}{}
					}
					m.unwatched[resolved] = struct{}{}
				}
			}
		}
	}
	m.sweepLocked()
}

// sweepLocked moves into the groups what runs the programs they hold.
func (m *Manager) sweepLocked() {
	all := processes()
	if m.blocked != nil {
		for _, id := range withDescendants(all, m.isBlocked) {
			_ = m.blocked.move(id)
		}
	}
	if m.group != nil {
		for _, id := range withDescendants(all, m.isChosen) {
			m.moveChosenLocked(id)
		}
	}
}

// Block keeps [paths] and what they start in a group whose sockets carry
// [route.BlockedMark], while a session is. An empty list ends it.
func (m *Manager) Block(paths []string) (int, error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if len(paths) == 0 {
		m.unblockLocked()
		return 0, nil
	}
	if !kernelCan() {
		return 0, fmt.Errorf("%w: %w", errors.ErrUnsupported, errUnsupportedKernel)
	}
	blocked := map[string]string{}
	folders := map[string]string{}
	for _, path := range paths {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		if IsFolder(path) {
			folders[resolved] = path
			continue
		}
		blocked[resolved] = path
	}
	named := len(blocked) + len(folders)
	if m.blocked == nil && named > 0 {
		group, err := openGroup(blockedGroupName, route.BlockedMark)
		if err != nil {
			return 0, err
		}
		m.blocked = group
	}
	if named > 0 {
		if err := m.watchLocked(); err != nil {
			m.unblockLocked()
			return 0, err
		}
	}
	for resolved := range blocked {
		if m.watcher.watch(filepath.Dir(resolved)) != nil {
			delete(blocked, resolved)
		}
	}
	for resolved := range folders {
		if m.watcher.watch(resolved) != nil {
			delete(folders, resolved)
		}
	}
	named = len(blocked) + len(folders)
	if named == 0 {
		m.unblockLocked()
		return 0, ErrNoApplications
	}
	m.blockedPaths, m.blockedFolders = blocked, folders
	m.trimMarksLocked()

	wanted := withDescendants(processes(), m.isBlocked)
	moved := 0
	for _, id := range wanted {
		if m.blocked.move(id) == nil {
			moved++
		}
	}
	left := m.blocked.keep(wanted)
	logging.Printf("app block: %d of %d programs and folders blocked, %d processes moved in, %d moved out",
		named, len(paths), moved, left)
	return named, nil
}

func (m *Manager) isBlocked(process linuxProcess) bool {
	return slices.ContainsFunc(process.programs, func(program string) bool {
		_, ok := m.entryOf(program, m.blockedPaths, m.blockedFolders)
		return ok
	})
}

func (m *Manager) unblockLocked() {
	if m.blocked != nil {
		m.blocked.release()
		m.blocked = nil
	}
	m.blockedPaths = nil
	m.blockedFolders = nil
	if m.group == nil && m.watcher != nil {
		m.watcher.close()
		m.watcher = nil
	}
	m.trimMarksLocked()
}

// trimMarksLocked leaves marked only the file systems the lists in force name:
// each mark sends the watcher every start on its file system.
func (m *Manager) trimMarksLocked() {
	if m.watcher == nil {
		return
	}
	var directories []string
	for _, kept := range []map[string]string{m.chosen, m.folders, m.blockedPaths, m.blockedFolders} {
		for resolved := range kept {
			directories = append(directories, m.directoryOf(resolved))
		}
	}
	m.watcher.retain(directories)
}

// Clear ends the session's policy and hands the group to the kill switch's
// chosen programs, if it holds any.
func (m *Manager) Clear() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.session = false
	m.rejected = nil
	if len(m.standby) == 0 {
		m.clearLocked()
		return
	}
	if _, err := m.applyLocked(ModeInclude, m.standby); err != nil {
		logging.Printf("split tunnel: the kill switch's chosen programs are not marked: %v", err)
	}
}

func (m *Manager) clearLocked() {
	if m.watcher != nil && m.blocked == nil {
		m.watcher.close()
		m.watcher = nil
	}
	if m.group != nil {
		m.group.release()
		m.group = nil
	}
	m.chosen = nil
	m.folders = nil
	m.reports = nil
	m.unwatched = nil
	m.trimMarksLocked()
}

// Reset takes away a group a service that ended without its cleanup left.
func (m *Manager) Reset() {
	if cgroup2Mounted() {
		releaseLeftover(groupName)
		releaseLeftover(blockedGroupName)
	}
}

// Release is the service going away: nothing stays marked.
func (m *Manager) Release() {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.session = false
	m.standby = nil
	m.rejected = nil
	m.unblockLocked()
	m.clearLocked()
}

func (m *Manager) Tracked(paths []string) []string {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.group == nil {
		return nil
	}
	running := map[string]bool{}
	for _, id := range m.group.members() {
		for _, program := range programsOf(id) {
			running[program] = true
		}
	}
	carried := map[string]bool{}
	for program := range running {
		if entry, ok := m.chosenEntry(program); ok {
			carried[entry] = true
		}
	}
	var tracked []string
	for _, path := range paths {
		if carried[path] {
			tracked = append(tracked, path)
		}
	}
	return tracked
}

func (m *Manager) Rejected() []string {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	return slices.Clone(m.rejected)
}

// RemoveService has nothing to remove: no driver is installed on Linux.
func RemoveService() error { return nil }

// directoryOf is where the watcher marks a path's file system: a folder's own,
// a program's the one holding it.
func (m *Manager) directoryOf(resolved string) string {
	_, chosen := m.folders[resolved]
	_, blocked := m.blockedFolders[resolved]
	if chosen || blocked {
		return resolved
	}
	return filepath.Dir(resolved)
}
