package winsvc

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/logging"
)

// InstallDirectory is where `install` puts the service: a subdirectory apart from
// the MSI's `Verqis`, which is how [RemovePrevious] tells the two apart.
func InstallDirectory() (string, error) {
	programFiles, err := windows.KnownFolderPath(
		windows.FOLDERID_ProgramFiles,
		windows.KF_FLAG_DEFAULT,
	)
	if err != nil {
		return "", err
	}
	return filepath.Join(programFiles, "Verqis", "Service"), nil
}

// Install copies the service and its drivers from beside [source], swapping them in
// only once the whole set is staged. The files before stay aside until the new
// service runs, and one that fails to start gives way to them.
func Install(source, client string) error {
	machine, err := systemInstaller()
	if err != nil {
		return err
	}
	return machine.install(source, client)
}

// installer is what installing acts on: the SCM, the directory `install`
// uses and the hardened data directory, each one a test can stand in for.
type installer struct {
	scm    controlManager
	target string
	data   string
	rename func(from, to string) error
	// saveRecord is jsonstore.Save unless a test fails it.
	saveRecord func(path string, record previousRecord) error
}

func systemInstaller() (installer, error) {
	target, err := InstallDirectory()
	if err != nil {
		return installer{}, err
	}
	data, err := DataRoot()
	if err != nil {
		return installer{}, err
	}
	return installer{scm: systemManager{}, target: target, data: data, rename: os.Rename}, nil
}

func (in installer) install(source, client string) error {
	if err := in.settlePrevious(); err != nil {
		return fmt.Errorf("the service an install before took down is not back: %w", err)
	}
	staged := in.target + ".new"
	if err := stage(source, staged); err != nil {
		return errors.Join(err, os.RemoveAll(staged))
	}
	before, err := in.scm.find(ManagerName)
	if err != nil {
		return errors.Join(err, os.RemoveAll(staged))
	}
	// Recorded before anything is taken away, so the next install can finish an interrupted rollback.
	previous := previousRecord{Unregistered: before == nil, SetAside: in.target + ".old"}
	if before != nil {
		previous.Config, previous.Running = before.config, before.running
	}
	recorded := false
	previous.ClientDirectory, recorded = in.recordedClientDirectory()
	previous.NoClientBefore = !recorded
	if _, err := os.Stat(in.target); errors.Is(err, fs.ErrNotExist) {
		previous.NothingBefore = true
	}
	if err := os.RemoveAll(previous.SetAside); err != nil {
		return errors.Join(err, os.RemoveAll(staged))
	}
	if err := in.save(previous); err != nil {
		return errors.Join(err, os.RemoveAll(staged))
	}
	if err = in.scm.stopAndDelete(ManagerName); err != nil {
		return errors.Join(err, os.RemoveAll(staged), in.restorePrevious())
	}
	if err = in.swapDirectory(staged, previous.SetAside); err != nil {
		return errors.Join(err, os.RemoveAll(staged), in.restorePrevious())
	}
	if err = recordClientDirectoryIn(in.data, client); err != nil {
		return errors.Join(err, in.restorePrevious())
	}
	previous.Superseded = true
	if err = in.save(previous); err != nil {
		return errors.Join(err, in.restorePrevious())
	}
	if err = in.scm.installManager(filepath.Join(in.target, filepath.Base(source))); err != nil {
		logging.Printf("install: the new service did not start, the one before is put back: %v", err)
		return errors.Join(err, in.restorePrevious())
	}
	// Until the record says so, the next install takes the new service down.
	committed, held, err := in.markCommitted()
	if err != nil {
		logging.Printf("install: the new service was not written down as kept, the one before is put back: %v", err)
		return errors.Join(err, in.restorePrevious())
	}
	if held {
		if err := in.letGo(committed); err != nil {
			logging.Printf("install: the files of the service before were left behind: %v", err)
		}
	}
	return nil
}

// controlManager is the part of the SCM installing goes through.
type controlManager interface {
	// find answers nil for a service that is not registered.
	find(name string) (*serviceFound, error)
	stopAndDelete(name string) error
	// register keeps the command line verbatim, as its arguments may not survive fresh escaping.
	register(name string, config mgr.Config) error
	start(name string) error
	installManager(executable string) error
}

type systemManager struct{}

func (systemManager) find(name string) (*serviceFound, error) { return foundService(name) }
func (systemManager) stopAndDelete(name string) error         { return StopAndDelete(name) }
func (systemManager) start(name string) error {
	return withService(name, func(service *mgr.Service) error {
		return startOnceStopped(reporting{service}, service.Name, time.Sleep)
	})
}
func (systemManager) installManager(executable string) error {
	return InstallManager(executable)
}

func (systemManager) register(name string, config mgr.Config) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.CreateService(name, unquote(config.BinaryPathName), config)
	if err != nil {
		return fmt.Errorf("the service before was not registered again: %w", err)
	}
	defer service.Close()
	if err := service.UpdateConfig(config); err != nil {
		return fmt.Errorf("the service before was registered again without its command line: %w", err)
	}
	return nil
}

// serviceFound is a service as [Install] found it. Nil is none.
type serviceFound struct {
	config  mgr.Config
	running bool
}

func foundService(name string) (*serviceFound, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer service.Close()
	config, err := service.Config()
	if err != nil {
		return nil, err
	}
	status, err := service.Query()
	if err != nil {
		return nil, err
	}
	running := status.State == svc.Running || status.State == svc.StartPending
	return &serviceFound{config: config, running: running}, nil
}

// restore registers [found] again and starts it if it ran.
func (in installer) restore(found serviceFound) error {
	if err := in.scm.register(ManagerName, found.config); err != nil {
		return err
	}
	if !found.running {
		return nil
	}
	return in.scm.start(ManagerName)
}

// stage copies the service beside [source] and its drivers into [staged].
func stage(source, staged string) error {
	if err := os.RemoveAll(staged); err != nil {
		return err
	}
	if err := os.MkdirAll(staged, 0o755); err != nil {
		return err
	}
	for _, name := range append([]string{filepath.Base(source)}, driverNames...) {
		from := filepath.Join(filepath.Dir(source), name)
		if err := copyFile(from, filepath.Join(staged, name)); err != nil {
			return fmt.Errorf("copying %s: %w", name, err)
		}
	}
	return nil
}

// swapDirectory puts [staged] at the target and the files there at [aside].
func (in installer) swapDirectory(staged, aside string) error {
	err := in.rename(in.target, aside)
	kept := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := in.rename(staged, in.target); err != nil {
		if kept {
			err = errors.Join(err, in.rename(aside, in.target))
		}
		return err
	}
	return nil
}

func Uninstall() error {
	if err := StopAndDelete(ManagerName); err != nil {
		return err
	}
	// Not [FinishRemovals]: the autostart record is already this uninstall's own.
	if err := removalRecord.finishAll(); err != nil {
		logging.Printf("removal: what earlier uninstalls set aside is unknown: %v", err)
	}
	if data, err := DataDirectory(); err == nil {
		if err := removalRecord.setAside(data); err != nil {
			logging.Printf("the data directory was left behind: %v", err)
		} else if err := leaveRemover(data); err != nil {
			logging.Printf("removal: no copy of the service to finish the removal with, the next run finishes it: %v", err)
		}
	}
	target, err := InstallDirectory()
	if err != nil {
		return err
	}
	return errors.Join(os.RemoveAll(target), os.RemoveAll(target+".new"), os.RemoveAll(target+".old"),
		os.RemoveAll(target+".before-msi"))
}

const dataDirectoryName = "Verqis Service"

func DataDirectory() (string, error) {
	programData, err := windows.KnownFolderPath(
		windows.FOLDERID_ProgramData,
		windows.KF_FLAG_DEFAULT,
	)
	if err != nil {
		return "", err
	}
	return filepath.Join(programData, dataDirectoryName), nil
}

// DataRoot is the hardened directory inside [DataDirectory], open only to the
// service and administrators. It only names the path, tunnel.PresetDataDirectory creates it.
func DataRoot() (string, error) {
	product, err := DataDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(product, "Data"), nil
}

// driverNames are copied beside the service. The split tunnel kernel service points at the copy.
var driverNames = []string{
	"wintun.dll",
	"mullvad-split-tunnel.sys",
	"mullvad-split-tunnel.cat",
	"mullvad-split-tunnel.inf",
}

func copyFile(from, to string) (err error) {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()

	destination, err := os.Create(to)
	if err != nil {
		return err
	}
	// A failed close can mean a truncated driver, which Windows rejects as badly signed.
	defer func() {
		if closeErr := destination.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	_, err = io.Copy(destination, source)
	return err
}

func unquote(path string) string {
	return strings.Trim(strings.TrimSpace(path), `"`)
}

// userDataSuffix limits the recursive delete this LocalSystem process runs on a
// path the installer passes.
const userDataSuffix = `io.verqis\verqis_client`

// RemoveUserData sets aside the application's data directory, its
// DPAPI-protected key included, for [FinishRemovals] to delete. The uninstaller
// passes the path because only it knows the profile.
func RemoveUserData(directory string) error {
	cleaned, err := userDataDirectory(directory)
	if err != nil {
		return err
	}
	return removalRecord.setAside(cleaned)
}

func userDataDirectory(directory string) (string, error) {
	cleaned := filepath.Clean(directory)
	if !strings.HasSuffix(strings.ToLower(cleaned), strings.ToLower(userDataSuffix)) {
		return "", fmt.Errorf("%s is not an application data directory", cleaned)
	}
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("%s is not an absolute path", cleaned)
	}
	// The removal runs as SYSTEM, so a junction on the way could lead into another profile.
	if err := refuseRedirection(filepath.Dir(cleaned)); err != nil {
		return "", err
	}
	return cleaned, nil
}

// refuseRedirection fails when [directory] or any directory above it is a
// reparse point.
func refuseRedirection(directory string) error {
	for {
		name, err := windows.UTF16PtrFromString(directory)
		if err != nil {
			return err
		}
		attributes, err := windows.GetFileAttributes(name)
		if err == nil && attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("%s leads elsewhere", directory)
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return nil
		}
		directory = parent
	}
}
