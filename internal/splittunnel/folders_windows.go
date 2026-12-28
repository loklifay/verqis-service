package splittunnel

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
)

// programExtensions are what a folder contributes: the kernel starts a PE file
// of any name, but these are the ones programs ship as. A script in the folder
// runs as its interpreter, which the folder does not name.
var programExtensions = []string{".exe", ".com", ".scr"}

// chosenProgram is one program a list names, with the entry that named it.
type chosenProgram struct {
	path   string
	chosen string

	// found: [path] came out of a walk of the resolved folder, so it is already the file's own path.
	found bool
}

var errNotAFolder = errors.New("not a folder this service may read")

// scanFolder lists the programs under [entry], at most [limit] of them, and
// whether there were more. A folder on a share or behind a symbolic link is not read.
func scanFolder(entry string, limit int) ([]string, bool, error) {
	root, err := finalDirectory(strings.TrimRight(normalizePath(entry), `\`))
	if err != nil {
		return nil, false, err
	}

	var programs []string
	truncated := false
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() || !isProgram(path) {
			return nil
		}
		if len(programs) == limit {
			truncated = true
			return fs.SkipAll
		}
		programs = append(programs, path)
		return nil
	})
	return programs, truncated, err
}

func isProgram(path string) bool {
	extension := filepath.Ext(path)
	return slices.ContainsFunc(programExtensions, func(known string) bool {
		return strings.EqualFold(extension, known)
	})
}

// volumeNameDOS asks GetFinalPathNameByHandleW for `\\?\C:\...`.
const volumeNameDOS = 0x0

// finalDirectory resolves a junction, a `subst` letter and short names in a
// folder's path, so that what the walk finds is named as the kernel names it.
func finalDirectory(path string) (string, error) {
	if strings.HasPrefix(path, `\`) || linked(path) {
		return "", errNotAFolder
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	handle, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)

	var information windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(handle, &information); err != nil {
		return "", err
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return "", errNotAFolder
	}
	final, err := finalPathOf(handle, volumeNameDOS)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(final, `\\?\UNC\`) {
		return "", errNotAFolder
	}
	return strings.TrimPrefix(final, `\\?\`), nil
}

// expand puts each folder's programs in its place, single programs first so
// that [ProgramLimit] cuts only folders, and one named twice takes one place.
// A folder that names nothing stands for itself and matches no process.
func expand(entries []string, scan func(entry string) ([]string, bool, error)) ([]chosenProgram, []Folder) {
	programs := make([]chosenProgram, 0, len(entries))
	taken := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !IsFolder(entry) {
			programs = append(programs, chosenProgram{path: entry, chosen: entry})
			taken[programKey(entry)] = true
		}
	}
	var folders []Folder
	for _, entry := range entries {
		if !IsFolder(entry) {
			continue
		}
		found, truncated, err := scan(entry)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			logging.Printf("split tunnel: a chosen folder was not read: %v", err)
		}
		held := 0
		for _, path := range found {
			key := programKey(path)
			if !taken[key] {
				if len(taken) >= ProgramLimit {
					truncated = true
					continue
				}
				taken[key] = true
				programs = append(programs, chosenProgram{path: path, chosen: entry, found: true})
			}
			held++
		}
		folders = append(folders, Folder{Path: entry, Programs: held, Truncated: truncated})
		if held == 0 {
			programs = append(programs, chosenProgram{path: entry, chosen: entry})
		}
	}
	return programs, folders
}

func programKey(path string) string { return strings.ToLower(normalizePath(path)) }

// folderWatch reports any file or folder made, renamed or removed under a
// chosen folder. The notifications are not read, the folder is walked again.
type folderWatch struct {
	handle  windows.Handle
	stop    windows.Handle
	arrived windows.Handle
	done    chan struct{}

	// The notifications are not read, only their arrival.
	buffer     []byte
	overlapped *windows.Overlapped
}

const folderNotifications = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_DIR_NAME

// watchFolder calls [changed] after each batch of changes, and once more when
// the folder goes away or the watch fails.
func watchFolder(entry string, changed func()) (*folderWatch, error) {
	root, err := finalDirectory(strings.TrimRight(normalizePath(entry), `\`))
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return nil, err
	}
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(handle)
		return nil, err
	}
	arrived, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(handle)
		windows.CloseHandle(stop)
		return nil, err
	}
	watch := &folderWatch{
		handle:     handle,
		stop:       stop,
		arrived:    arrived,
		done:       make(chan struct{}),
		buffer:     make([]byte, 4096),
		overlapped: &windows.Overlapped{HEvent: arrived},
	}
	// Armed before the caller goes on: a change made before the first request is not kept.
	if err = watch.arm(); err != nil {
		windows.CloseHandle(handle)
		windows.CloseHandle(stop)
		windows.CloseHandle(arrived)
		return nil, err
	}
	go watch.read(changed)
	return watch, nil
}

func (w *folderWatch) arm() error {
	*w.overlapped = windows.Overlapped{HEvent: w.arrived}
	err := windows.ReadDirectoryChanges(w.handle, &w.buffer[0], uint32(len(w.buffer)), true,
		folderNotifications, nil, w.overlapped, 0)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}
	return nil
}

func (w *folderWatch) read(changed func()) {
	defer logging.Recover("watching a chosen folder")
	defer close(w.done)
	for {
		which, err := windows.WaitForMultipleObjects([]windows.Handle{w.arrived, w.stop}, false, windows.INFINITE)
		var transferred uint32
		if err != nil || which != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(w.handle, w.overlapped)
			_ = windows.GetOverlappedResult(w.handle, w.overlapped, &transferred, true)
			return
		}
		if err = windows.GetOverlappedResult(w.handle, w.overlapped, &transferred, false); err != nil &&
			!errors.Is(err, windows.ERROR_NOTIFY_ENUM_DIR) {
			changed()
			return
		}
		_ = windows.ResetEvent(w.arrived)
		if err = w.arm(); err != nil {
			changed()
			return
		}
		changed()
	}
}

func (w *folderWatch) close() {
	_ = windows.SetEvent(w.stop)
	<-w.done
	windows.CloseHandle(w.handle)
	windows.CloseHandle(w.stop)
	windows.CloseHandle(w.arrived)
}

// finalPathOf is GetFinalPathNameByHandleW with a buffer grown to fit.
func finalPathOf(handle windows.Handle, flags uint32) (string, error) {
	var written uint32
	filled, err := grownBuffer(windows.MAX_PATH, 32*1024, func(buffer []uint16) error {
		var err error
		written, err = windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), flags)
		if err == nil && int(written) >= len(buffer) {
			return windows.ERROR_INSUFFICIENT_BUFFER
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(filled[:written]), nil
}

// folderState follows the folders the lists in force name. [Manager.mutex] guards
// all of it but [changes], which a watch reports into without it.
type folderState struct {
	watches map[string]*folderWatch
	found   map[string]scanned
	reports []Folder

	// spared are never taken from a folder: the client's own programs.
	spared []string

	changes folderChanges
}

type scanned struct {
	paths     []string
	truncated bool
}

// folderChanges gathers what the watches report until they fall quiet: an
// update is a burst of files, and each new list makes the driver weigh every
// process again.
type folderChanges struct {
	mutex sync.Mutex
	dirty map[string]bool
	timer *time.Timer
}

// folderQuiet is how long a folder stays still before it is walked again.
const folderQuiet = time.Second

// namedPrograms is a list as the driver takes it.
type namedPrograms struct {
	devices  []string
	rejected []string

	// chosen maps a device path, lowercase, to the entry that named it.
	chosen  map[string]string
	folders []Folder
}

// namesLocked expands [entries] and names each program as the driver compares.
// An entry none of whose programs could be named is rejected.
func (m *Manager) namesLocked(entries []string) namedPrograms {
	return nameAsKernel(expand(entries, m.scanLocked))
}

func nameAsKernel(programs []chosenProgram, folders []Folder) namedPrograms {
	return namePrograms(programs, folders, devicePath, func(path string) (string, error) {
		return DevicePath(path, dosDevice)
	})
}

// namePrograms converts what [expand] found: a chosen path through
// [convertChosen], one the walk found through [convertFound].
func namePrograms(programs []chosenProgram, folders []Folder, convertChosen, convertFound func(string) (string, error)) namedPrograms {
	named := namedPrograms{chosen: make(map[string]string, len(programs)), folders: folders}
	converted := map[string]bool{}
	for _, program := range programs {
		convert := convertChosen
		if program.found {
			convert = convertFound
		}
		device, err := convert(program.path)
		if err != nil {
			continue
		}
		converted[program.chosen] = true
		key := strings.ToLower(device)
		if _, seen := named.chosen[key]; seen {
			continue
		}
		named.chosen[key] = program.chosen
		named.devices = append(named.devices, device)
	}
	for _, program := range programs {
		if !converted[program.chosen] && !slices.Contains(named.rejected, program.chosen) {
			// Not logged: the path names the user.
			named.rejected = append(named.rejected, program.chosen)
		}
	}
	return named
}

// SpareFromFolders keeps [programs], the client's own, out of every folder a list names,
// so the client never loses the network it reaches the servers through.
func (m *Manager) SpareFromFolders(programs []string) {
	spared := make([]string, 0, len(programs))
	for _, program := range programs {
		if final, err := finalPath(normalizePath(program), volumeNameDOS); err == nil {
			program = strings.TrimPrefix(final, `\\?\`)
		}
		spared = append(spared, program)
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.folders.spared = spared
}

// FollowBlocked expands the app block's list as [Manager.Programs] does and watches its
// folders, so that a program they gain is reported to [Manager.OnFoldersMoved]. Nil ends it.
func (m *Manager) FollowBlocked(entries []string) []string {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.blockedPaths = slices.Clone(entries)
	m.watchFoldersLocked()
	programs, folders := expand(entries, m.scanLocked)
	m.blockedBy = nameAsKernel(programs, folders).chosen
	return pathsOf(programs)
}

// Programs expands [entries] for the kill switch and the app block, which name
// each program to WFP themselves. A folder with nothing in it stays as spelled.
func (m *Manager) Programs(entries []string) []string {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	programs, _ := expand(entries, m.scanLocked)
	return pathsOf(programs)
}

func pathsOf(programs []chosenProgram) []string {
	paths := make([]string, 0, len(programs))
	for _, program := range programs {
		paths = append(paths, program.path)
	}
	return paths
}

// scanLocked answers from the last walk of a watched folder. One not watched
// is walked every time.
func (m *Manager) scanLocked(entry string) ([]string, bool, error) {
	found, cached := m.folders.found[entry]
	if !cached {
		paths, truncated, err := scanFolder(entry, ProgramLimit)
		if err != nil {
			return nil, false, err
		}
		found = scanned{paths: paths, truncated: truncated}
		if _, watched := m.folders.watches[entry]; watched {
			if m.folders.found == nil {
				m.folders.found = map[string]scanned{}
			}
			m.folders.found[entry] = found
		}
	}
	paths := slices.DeleteFunc(slices.Clone(found.paths), func(path string) bool {
		return slices.ContainsFunc(m.folders.spared, func(spared string) bool {
			return strings.EqualFold(spared, path)
		})
	})
	return paths, found.truncated, nil
}

// watchFoldersLocked watches the folders the session's list, the standby and
// the app block name, and no others.
func (m *Manager) watchFoldersLocked() {
	wanted := map[string]bool{}
	for _, list := range [][]string{m.sessionPaths, m.standby, m.blockedPaths} {
		for _, entry := range list {
			if IsFolder(entry) {
				wanted[entry] = true
			}
		}
	}
	for entry, watch := range m.folders.watches {
		if !wanted[entry] {
			watch.close()
			delete(m.folders.watches, entry)
			delete(m.folders.found, entry)
		}
	}
	for entry := range wanted {
		if _, watched := m.folders.watches[entry]; watched {
			continue
		}
		watch, err := watchFolder(entry, func() { m.folderChanged(entry) })
		if err != nil {
			// A folder not there yet is walked again with the next policy.
			continue
		}
		if m.folders.watches == nil {
			m.folders.watches = map[string]*folderWatch{}
		}
		m.folders.watches[entry] = watch
		delete(m.folders.found, entry)
	}
}

func (m *Manager) folderChanged(entry string) {
	changes := &m.folders.changes
	changes.mutex.Lock()
	defer changes.mutex.Unlock()
	if changes.dirty == nil {
		changes.dirty = map[string]bool{}
	}
	changes.dirty[entry] = true
	if changes.timer == nil {
		changes.timer = time.AfterFunc(folderQuiet, m.recountFolders)
		return
	}
	changes.timer.Reset(folderQuiet)
}

// recountFolders walks the folders that changed and tells [Manager.OnFoldersMoved]
// where what they hold did, or where [ProgramLimit] began or ceased to cut one.
// Only other programs have the standby put back.
func (m *Manager) recountFolders() {
	defer logging.Recover("walking the chosen folders again")
	changes := &m.folders.changes
	changes.mutex.Lock()
	dirty := changes.dirty
	changes.dirty = nil
	changes.timer = nil
	changes.mutex.Unlock()

	m.mutex.Lock()
	moved, recut := false, false
	for entry := range dirty {
		watch, watched := m.folders.watches[entry]
		if !watched {
			continue
		}
		select {
		case <-watch.done:
			// Gone with its folder. A folder made again is watched afresh.
			watch.close()
			delete(m.folders.watches, entry)
		default:
		}
		_, cached := m.folders.found[entry]
		var before []string
		var cutBefore bool
		if cached {
			before, cutBefore, _ = m.scanLocked(entry)
		}
		delete(m.folders.found, entry)
		after, cut, _ := m.scanLocked(entry)
		if !cached || !slices.Equal(before, after) {
			moved = true
		}
		recut = recut || cut != cutBefore
	}
	m.watchFoldersLocked()
	if !m.session && len(m.standby) > 0 && m.held {
		if moved {
			if err := m.holdStandbyLocked(); err != nil {
				logging.Printf("split tunnel: the kill switch's chosen folders were not held again: %v", err)
			}
		} else if recut {
			m.folders.reports = m.namesLocked(m.standby).folders
		}
	}
	moved = (moved || recut) && (m.session || len(m.standby) > 0 || len(m.blockedPaths) > 0)
	listener := m.OnFoldersMoved
	m.mutex.Unlock()

	if moved && listener != nil {
		logging.Printf("split tunnel: the programs in a chosen folder changed")
		listener()
	}
}
