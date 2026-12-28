package winsvc

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// autostartValue is the `Run` value the application writes for itself, in
// lib/data/desktop/windows_autostart.dart of the client.
const autostartValue = "VerqisClient"

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

type autostarts struct {
	users      registry.Key
	usersPath  string
	record     registry.Key
	recordPath string
}

var autostartEntries = autostarts{
	users:      registry.USERS,
	record:     registry.LOCAL_MACHINE,
	recordPath: `SOFTWARE\Verqis\Service\Autostart`,
}

// RemoveAutostart deletes the application's autostart entry from every loaded
// profile where it starts the executable in directory. Profiles that are not
// loaded are out of reach, and a portable copy elsewhere keeps its entry.
func RemoveAutostart(directory string) (removed int, err error) {
	return autostartEntries.remove(directory)
}

// PutBackAutostart is the rollback of [RemoveAutostart]. An entry written since
// stays as it is.
func PutBackAutostart() error { return autostartEntries.putBack() }

// remove records each entry before deleting it, and deletes one it could not
// record: an uninstall that goes through leaves none.
func (a autostarts) remove(directory string) (removed int, err error) {
	users, err := registry.OpenKey(a.users, a.usersPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return 0, err
	}
	defer users.Close()

	profiles, err := users.ReadSubKeyNames(-1)
	if err != nil {
		return 0, err
	}
	failures := []error{a.forget()}
	for _, profile := range profiles {
		if strings.HasSuffix(profile, "_Classes") {
			continue
		}
		key, err := a.openRun(profile)
		if err != nil {
			continue
		}
		command, kind, err := key.GetStringValue(autostartValue)
		if err == nil && startsFrom(command, directory) {
			failures = append(failures, a.note(profile, command, kind))
			if err := key.DeleteValue(autostartValue); err != nil {
				failures = append(failures, err)
			} else {
				removed++
			}
		}
		key.Close()
	}
	return removed, errors.Join(failures...)
}

func (a autostarts) openRun(profile string) (registry.Key, error) {
	path := profile + `\` + runKey
	if a.usersPath != "" {
		path = a.usersPath + `\` + path
	}
	return registry.OpenKey(a.users, path, registry.QUERY_VALUE|registry.SET_VALUE)
}

func (a autostarts) note(profile, command string, kind uint32) error {
	record, _, err := registry.CreateKey(a.record, a.recordPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer record.Close()
	return setString(record, profile, command, kind)
}

// putBack forgets the record even where an entry did not come back, as a later
// rollback is of another uninstall.
func (a autostarts) putBack() error {
	record, err := registry.OpenKey(a.record, a.recordPath, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	profiles, err := record.ReadValueNames(-1)
	failures := []error{err}
	for _, profile := range profiles {
		command, kind, err := record.GetStringValue(profile)
		if err == nil {
			err = a.restore(profile, command, kind)
		}
		failures = append(failures, err)
	}
	record.Close()
	return errors.Join(append(failures, a.forget())...)
}

func (a autostarts) restore(profile, command string, kind uint32) error {
	key, err := a.openRun(profile)
	if err != nil {
		return err
	}
	defer key.Close()
	if _, _, err := key.GetValue(autostartValue, nil); !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return setString(key, autostartValue, command, kind)
}

func (a autostarts) forget() error {
	err := registry.DeleteKey(a.record, a.recordPath)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

func setString(key registry.Key, name, value string, kind uint32) error {
	if kind == registry.EXPAND_SZ {
		return key.SetExpandStringValue(name, value)
	}
	return key.SetStringValue(name, value)
}

// startsFrom reports whether command runs an executable in directory. The
// application always quotes its path, so an unquoted command is not its own.
func startsFrom(command, directory string) bool {
	if !strings.HasPrefix(command, `"`) {
		return false
	}
	executable, _, closed := strings.Cut(command[1:], `"`)
	if !closed || executable == "" {
		return false
	}
	return inDirectory(executable, directory)
}

func inDirectory(executable, directory string) bool {
	return strings.EqualFold(
		filepath.Dir(filepath.Clean(executable)),
		filepath.Clean(directory),
	)
}
