package splittunnel

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processNameNative is the device form the driver compares.
const processNameNative = 1

// processNameDos is the `C:\` form the picker shows and the policy is written in.
const processNameDos = 0

// Snapshot is every process with its parent and image path. The whole tree goes in,
// since a child inherits its parent's state.
func Snapshot() ([]Process, error) {
	processes, err := snapshot(nil)
	if err != nil {
		return nil, err
	}
	trustParents(processes)
	return processes, nil
}

// SnapshotNamed reads image paths only for [names], lowercased file names.
// The other processes stay, without a path, as possible parents.
func SnapshotNamed(names map[string]bool) ([]Process, error) { return snapshot(names) }

func snapshot(names map[string]bool) ([]Process, error) {
	processes := make([]Process, 0, 256)
	err := walk(func(entry *windows.ProcessEntry32) {
		if entry.ProcessID == 0 {
			return
		}
		path := ""
		if names == nil || names[strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))] {
			path = imagePath(entry.ProcessID, processNameNative)
		}
		var created uint64
		if names == nil {
			created = creationTime(entry.ProcessID)
		}
		processes = append(processes, Process{
			ID:         entry.ProcessID,
			ParentID:   entry.ParentProcessID,
			DevicePath: path,
			Created:    created,
		})
	})
	if err != nil {
		return nil, err
	}
	if len(processes) == 0 {
		return nil, ErrNoProcesses
	}
	return processes, nil
}

// RunningPrograms is every distinct executable running now, sorted by name.
// As SYSTEM it can read other users' and elevated processes.
func RunningPrograms() ([]Program, error) {
	paths := make(map[string]string, 128)
	err := walk(func(entry *windows.ProcessEntry32) {
		if entry.ProcessID == 0 {
			return
		}
		path := imagePath(entry.ProcessID, processNameDos)
		if path == "" {
			return
		}
		// Keyed case-insensitively, as Windows compares paths.
		paths[strings.ToLower(path)] = path
	})
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, ErrNoProcesses
	}

	system := strings.ToLower(os.Getenv("SystemRoot"))
	if system == "" {
		system = `c:\windows`
	}
	// With the separator, or `c:\windows.old` would count as system.
	system = strings.TrimRight(system, `\`) + `\`

	programs := make([]Program, 0, len(paths))
	for key, path := range paths {
		programs = append(programs, Program{
			Path:   path,
			Name:   filepath.Base(path),
			System: strings.HasPrefix(key, system),
		})
	}
	sort.Slice(programs, func(first, second int) bool {
		left, right := programs[first], programs[second]
		byName := strings.Compare(strings.ToLower(left.Name), strings.ToLower(right.Name))
		if byName != 0 {
			return byName < 0
		}
		return strings.ToLower(left.Path) < strings.ToLower(right.Path)
	})
	return programs, nil
}

// walk calls visit for every entry of one process snapshot.
func walk(visit func(entry *windows.ProcessEntry32)) error {
	handle, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(handle, &entry); err != nil {
		return err
	}

	for {
		visit(&entry)
		if err = windows.Process32Next(handle, &entry); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return nil
			}
			return err
		}
	}
}

// imagePath answers "" when a process will not open.
func imagePath(id uint32, form uint32) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, id)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)

	var written uint32
	filled, err := grownBuffer(windows.MAX_PATH, 32*1024, func(buffer []uint16) error {
		written = uint32(len(buffer))
		return windows.QueryFullProcessImageName(handle, form, &buffer[0], &written)
	})
	if err != nil {
		return ""
	}
	return windows.UTF16ToString(filled[:written])
}

// creationTime answers zero when a process will not open.
func creationTime(id uint32) uint64 {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, id)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(handle)

	var created, exited, kernel, user windows.Filetime
	if err = windows.GetProcessTimes(handle, &created, &exited, &kernel, &user); err != nil {
		return 0
	}
	return uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
}

// grownBuffer doubles the buffer up to [ceiling] while the call answers
// ERROR_INSUFFICIENT_BUFFER.
func grownBuffer(from, ceiling int, ask func(buffer []uint16) error) ([]uint16, error) {
	buffer := make([]uint16, from)
	for {
		err := ask(buffer)
		if err == nil {
			return buffer, nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || len(buffer) >= ceiling {
			return nil, err
		}
		buffer = make([]uint16, 2*len(buffer))
	}
}

// dosDevice is QueryDosDeviceW with a growing buffer, so a long device name is not
// truncated.
func dosDevice(letter string) (string, error) {
	name := windows.StringToUTF16Ptr(letter)
	filled, err := grownBuffer(1024, 64*1024, func(buffer []uint16) error {
		written, err := windows.QueryDosDevice(name, &buffer[0], uint32(len(buffer)))
		// Nothing written and no error: the letter names no device.
		if err == nil && written == 0 {
			return windows.ERROR_FILE_NOT_FOUND
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(filled), nil
}

// devicePath names a file that is there as the kernel names its image, past
// junctions, links, `subst` letters and short names. One not yet installed,
// or on a share, keeps the spelled form.
func devicePath(path string) (string, error) {
	if _, shared := SharedDevicePath(path); !shared {
		if final, err := finalPath(normalizePath(path), volumeNameNT); err == nil {
			return final, nil
		}
	}
	return DevicePath(path, dosDevice)
}

// linked reads every component without following it, the drive root aside.
func linked(path string) bool {
	parts := splitPath(path)
	if len(parts) < 2 {
		return true
	}
	walked := parts[0] + `\`
	for _, part := range parts[1:] {
		walked = filepath.Join(walked, part)
		information, err := os.Lstat(walked)
		if errors.Is(err, fs.ErrNotExist) {
			return false
		}
		if err != nil || information.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// volumeNameNT asks GetFinalPathNameByHandleW for `\Device\HarddiskVolume3\...`.
const volumeNameNT = 0x2

// finalPath opens nothing past a symbolic link, which may lead this service to
// a share. A junction leads only to a volume of this machine.
func finalPath(path string, form uint32) (string, error) {
	if linked(path) {
		return "", errors.New("a symbolic link on the way")
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	file, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(file)

	var information windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(file, &information); err != nil {
		return "", err
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return "", errors.New("a directory is not a program")
	}

	return finalPathOf(file, form)
}
