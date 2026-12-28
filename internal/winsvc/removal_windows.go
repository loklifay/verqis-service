package winsvc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"verqis-service/internal/logging"
)

// removingSuffix marks a directory an uninstall set aside: until the uninstall
// is over its rollback can still put the directory back.
const removingSuffix = ".removing"

// removals records the directories set aside and not yet removed, where only
// administrators write: whatever it names is deleted as the system.
type removals struct {
	root registry.Key
	path string
}

var removalRecord = removals{root: registry.LOCAL_MACHINE, path: `SOFTWARE\Verqis\Service`}

const removalsValue = "SetAside"

func (r removals) list() ([]string, error) {
	key, err := registry.OpenKey(r.root, r.path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close()
	listed, _, err := key.GetStringsValue(removalsValue)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	return listed, err
}

func (r removals) write(listed []string) error {
	key, _, err := registry.CreateKey(r.root, r.path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if len(listed) == 0 {
		if err := key.DeleteValue(removalsValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	return key.SetStringsValue(removalsValue, listed)
}

func (r removals) add(directory string) error {
	listed, err := r.list()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(listed, func(entry string) bool { return strings.EqualFold(entry, directory) }) {
		return nil
	}
	return r.write(append(listed, directory))
}

func (r removals) drop(directory string) error {
	listed, err := r.list()
	if err != nil {
		return err
	}
	return r.write(slices.DeleteFunc(listed, func(entry string) bool { return strings.EqualFold(entry, directory) }))
}

// setAside renames [directory] for its rollback to put back, recorded first so
// that nothing set aside goes unrecorded. One set aside before and still
// recorded is removed first, and one that is not ours stops it.
func (r removals) setAside(directory string) error {
	if _, err := os.Lstat(directory); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	aside := directory + removingSuffix
	if _, err := os.Lstat(aside); err == nil {
		listed, err := r.list()
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(listed, func(entry string) bool { return strings.EqualFold(entry, directory) }) {
			return fmt.Errorf("%s is in the way and not ours to remove", aside)
		}
		r.finish(directory)
		if _, err := os.Lstat(aside); err == nil {
			return fmt.Errorf("%s from an earlier uninstall is still in the way", aside)
		}
	}
	if err := r.add(directory); err != nil {
		return err
	}
	if err := os.Rename(directory, aside); err != nil {
		if dropped := r.drop(directory); dropped != nil {
			logging.Printf("removal: %s stays recorded though it was not set aside: %v", directory, dropped)
		}
		return err
	}
	return nil
}

// putBack undoes [removals.setAside]. The record goes even when the rename
// fails, so that what could not be put back is never removed unasked.
func (r removals) putBack(directory string) error {
	aside := directory + removingSuffix
	var err error
	if _, statErr := os.Lstat(aside); statErr == nil {
		err = os.Rename(aside, directory)
	}
	return errors.Join(err, r.drop(directory))
}

// finish removes what [directory] was set aside as, and the company directory
// above user data once it holds nothing else.
func (r removals) finish(directory string) {
	if err := removable(directory); err != nil {
		logging.Printf("removal: %s is not removed and no longer recorded: %v", directory, err)
		_ = r.drop(directory)
		return
	}
	aside := directory + removingSuffix
	if remover, err := executable(); err == nil && isWithin(remover, aside) {
		r.finishAround(aside, remover)
		return
	}
	if err := os.RemoveAll(aside); err != nil {
		logging.Printf("removal: %s stays for the next try: %v", directory, err)
		return
	}
	if isUserData(directory) {
		_ = os.Remove(filepath.Dir(directory))
	}
	if err := r.drop(directory); err != nil {
		logging.Printf("removal: %s was removed and is still recorded: %v", directory, err)
	}
}

// finishAround removes everything in [aside] but [remover], the copy of the
// service the uninstall's commit runs from. Those two are left to the next boot,
// and the record stays for whatever the boot does not remove.
func (r removals) finishAround(aside, remover string) {
	entries, err := os.ReadDir(aside)
	if err != nil {
		logging.Printf("removal: %s would not list: %v", aside, err)
		return
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.Name(), filepath.Base(remover)) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(aside, entry.Name())); err != nil {
			logging.Printf("removal: %s stays for the next try: %v", entry.Name(), err)
		}
	}
	for _, path := range []string{remover, aside} {
		if err := removeAtBoot(path); err != nil {
			logging.Printf("removal: %s stays for the next run: %v", path, err)
		}
	}
}

var executable = os.Executable

var removeAtBoot = scheduleAtBoot

func scheduleAtBoot(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(name, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func isWithin(path, directory string) bool {
	relative, err := filepath.Rel(directory, path)
	return err == nil && relative != "." && !strings.HasPrefix(relative, "..") && !filepath.IsAbs(relative)
}

func (r removals) finishAll() error {
	listed, err := r.list()
	if err != nil {
		return err
	}
	for _, directory := range listed {
		r.finish(directory)
	}
	return nil
}

// removable holds a recorded directory to what an uninstall sets aside: the
// service's data directory or the application's, never through a junction.
func removable(directory string) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return fmt.Errorf("%s is not a clean absolute path", directory)
	}
	if !isUserData(directory) && !strings.EqualFold(filepath.Base(directory), dataDirectoryName) {
		return fmt.Errorf("%s is not a directory an uninstall sets aside", directory)
	}
	return refuseRedirection(filepath.Dir(directory))
}

func isUserData(directory string) bool {
	return strings.HasSuffix(strings.ToLower(directory), strings.ToLower(`\`+userDataSuffix))
}

// FinishRemovals deletes what earlier uninstalls set aside and recorded: by the time an installer or the service runs
// again, they are over.
func FinishRemovals() error {
	return errors.Join(removalRecord.finishAll(), autostartEntries.forget())
}

// removerName is the copy of the service [Uninstall] leaves in the data it set
// aside, for the uninstall's commit to finish the removal with once the
// installed one is gone.
const removerName = "verqis-service.exe"

// PutBackData is the rollback of the data directory [Uninstall] set aside.
func PutBackData() error {
	data, err := DataDirectory()
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(data+removingSuffix, removerName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		logging.Printf("removal: the copy of the service stays among the data put back: %v", err)
	}
	return removalRecord.putBack(data)
}

// leaveRemover copies the running service into [data]'s set-aside directory.
func leaveRemover(data string) error {
	running, err := executable()
	if err != nil {
		return err
	}
	return copyFile(running, filepath.Join(data+removingSuffix, removerName))
}

// PutBackUserData is the rollback of [RemoveUserData].
func PutBackUserData(directory string) error {
	cleaned, err := userDataDirectory(directory)
	if err != nil {
		return err
	}
	return removalRecord.putBack(cleaned)
}
