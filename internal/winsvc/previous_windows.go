package winsvc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
)

// previousRecordName is where [RemovePrevious] writes down what it took away,
// in the directory only the service and administrators can write.
const previousRecordName = "previous-service.json"

// previousRecord is a service [RemovePrevious] took down for the MSI: the
// rollback of that install puts it back from here, and its commit lets it go.
type previousRecord struct {
	Config          mgr.Config `json:"config"`
	Running         bool       `json:"running"`
	ClientDirectory string     `json:"clientDirectory,omitempty"`
	// NoClientBefore is a button's install over no recorded directory: putting
	// back forgets the one it recorded. An MSI's leaves the record alone.
	NoClientBefore bool `json:"noClientBefore,omitempty"`
	// SetAside is where the directory of `install` waits instead of being
	// deleted, while the install can still fail.
	SetAside string `json:"setAside,omitempty"`
	// Unregistered is a first install: putting back leaves no service.
	Unregistered bool `json:"unregistered,omitempty"`
	// NothingBefore is a target that did not exist: putting back removes it.
	NothingBefore bool `json:"nothingBefore,omitempty"`
	// Superseded is a registration under the name that is the new service's,
	// whatever path it has, running from the directory putting back replaces.
	Superseded bool `json:"superseded,omitempty"`
	// Committed is an install that went through. Only letting go is left.
	Committed bool `json:"committed,omitempty"`
}

// RemovePrevious removes a manager service registered from another directory, since
// Windows Installer cannot create a service whose name exists. It is set aside
// with the `install` directory for [RestorePrevious] to put back.
func RemovePrevious(executable string) error {
	machine, err := systemInstaller()
	if err != nil {
		return err
	}
	return machine.removePrevious(executable)
}

func (in installer) removePrevious(executable string) error {
	if err := in.settlePrevious(); err != nil {
		return fmt.Errorf("the service an install before took down is not back: %w", err)
	}
	found, err := in.scm.find(ManagerName)
	if err != nil || found == nil {
		return err
	}
	registered := filepath.Dir(unquote(found.config.BinaryPathName))
	if strings.EqualFold(registered, filepath.Dir(executable)) {
		return nil
	}

	previous := previousRecord{Config: found.config, Running: found.running}
	previous.ClientDirectory, _ = in.recordedClientDirectory()
	// Only the directory `install` uses is ours to take away.
	if strings.EqualFold(registered, in.target) {
		previous.SetAside = in.target + ".before-msi"
		if err := os.RemoveAll(previous.SetAside); err != nil {
			return err
		}
	}
	if err := in.save(previous); err != nil {
		return err
	}
	if err = in.scm.stopAndDelete(ManagerName); err != nil {
		return errors.Join(err, in.restorePrevious())
	}
	if previous.SetAside == "" {
		return nil
	}
	return in.rename(in.target, previous.SetAside)
}

// settlePrevious finishes what an install before left half done: its rollback,
// or the letting go of what it kept for one.
func (in installer) settlePrevious() error {
	previous, err := jsonstore.Read[previousRecord](in.recordPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if errors.Is(err, jsonstore.ErrMalformed) {
		logging.Printf("install: %v; what it named is not put back", err)
		return os.Remove(in.recordPath())
	}
	if err != nil {
		return err
	}
	if previous.Committed {
		return in.letGo(previous)
	}
	logging.Printf("install: the service an install before took down is put back first")
	return in.restorePrevious()
}

// RestorePrevious is the rollback of [RemovePrevious]: the directory set aside
// goes back, the service is registered again as it was and started if it ran,
// and a registration of the new service still in the way is removed.
func RestorePrevious() error {
	machine, err := systemInstaller()
	if err != nil {
		return err
	}
	return machine.restorePrevious()
}

func (in installer) restorePrevious() error {
	record := in.recordPath()
	previous, err := jsonstore.Read[previousRecord](record)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// An MSI writes its commit before Windows Installer finishes, so a later rollback can still follow it.
	if previous.Committed {
		previous.Committed = false
		if err := in.save(previous); err != nil {
			return err
		}
	}
	if previous.Superseded {
		if err := in.scm.stopAndDelete(ManagerName); err != nil {
			return fmt.Errorf("the new service holding the directory did not stop: %w", err)
		}
	}
	failures := []error{in.putBack(previous)}
	// Before the service starts: it reads the client directory once, at start.
	switch {
	case previous.ClientDirectory != "":
		failures = append(failures, recordClientDirectoryIn(in.data, previous.ClientDirectory))
	case previous.NoClientBefore:
		failures = append(failures, forgetClientDirectoryIn(in.data))
	}
	if previous.Unregistered {
		failures = append(failures, in.scm.stopAndDelete(ManagerName))
	} else if err := errors.Join(failures...); err == nil {
		failures = append(failures, in.registerAgain(previous))
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	return os.Remove(record)
}

// CommitPrevious writes down that the install which called [RemovePrevious]
// went through, so that the next install lets go of what it kept instead of
// putting it back.
func CommitPrevious() error {
	machine, err := systemInstaller()
	if err != nil {
		return err
	}
	return machine.commitPrevious()
}

func (in installer) commitPrevious() error {
	_, _, err := in.markCommitted()
	return err
}

// LetGoPrevious removes what [RemovePrevious] kept for a rollback once
// [CommitPrevious] has written the install down as done.
func LetGoPrevious() error {
	machine, err := systemInstaller()
	if err != nil {
		return err
	}
	return machine.letGoPrevious()
}

// markCommitted answers the record it marked, false for none.
func (in installer) markCommitted() (previousRecord, bool, error) {
	previous, err := jsonstore.Read[previousRecord](in.recordPath())
	if errors.Is(err, fs.ErrNotExist) {
		return previousRecord{}, false, nil
	}
	if err != nil {
		return previousRecord{}, false, err
	}
	if !previous.Committed {
		previous.Committed = true
		if err := in.save(previous); err != nil {
			return previousRecord{}, false, err
		}
	}
	return previous, true, nil
}

func (in installer) letGoPrevious() error {
	previous, err := jsonstore.Read[previousRecord](in.recordPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !previous.Committed {
		return errors.New("the install that set the service before aside is not committed")
	}
	return in.letGo(previous)
}

// letGo removes what a committed record kept, the record last.
func (in installer) letGo(previous previousRecord) error {
	if previous.SetAside != "" {
		if err := os.RemoveAll(previous.SetAside); err != nil {
			return err
		}
	}
	return os.Remove(in.recordPath())
}

func (in installer) save(previous previousRecord) error {
	if in.saveRecord != nil {
		return in.saveRecord(in.recordPath(), previous)
	}
	return jsonstore.Save(in.recordPath(), previous)
}

func (in installer) recordPath() string {
	return filepath.Join(in.data, previousRecordName)
}

func (in installer) recordedClientDirectory() (string, bool) {
	return recordedClientDirectoryIn(in.data)
}

// putBack moves the directory set aside back in place of whatever stands at
// the target. Nothing set aside puts nothing back.
func (in installer) putBack(previous previousRecord) error {
	if previous.SetAside == "" {
		return nil
	}
	if _, err := os.Stat(previous.SetAside); errors.Is(err, fs.ErrNotExist) {
		if previous.NothingBefore {
			return os.RemoveAll(in.target)
		}
		return nil
	}
	if err := os.RemoveAll(in.target); err != nil {
		return err
	}
	return in.rename(previous.SetAside, in.target)
}

func (in installer) registerAgain(previous previousRecord) error {
	found, err := in.scm.find(ManagerName)
	if err != nil {
		return err
	}
	if found != nil && strings.EqualFold(found.config.BinaryPathName, previous.Config.BinaryPathName) {
		if previous.Running && !found.running {
			return in.scm.start(ManagerName)
		}
		return nil
	}
	if found != nil {
		if err := in.scm.stopAndDelete(ManagerName); err != nil {
			return err
		}
	}
	return in.restore(serviceFound{config: previous.Config, running: previous.Running})
}
