package splittunnel

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
	"verqis-service/internal/winsvc"
)

var (
	ErrNotOriginals  = errors.New("the original client does not hold the driver")
	ErrStillHeld     = errors.New("another program still holds the driver")
	ErrInUse         = errors.New("a policy of this service is in the driver")
	ErrNothingToGive = errors.New("the original client was not stopped from here")
)

// originalRecord is how the original's service was before [Manager.TakeFromOriginal] stopped it.
type originalRecord struct {
	// StartType is zero unless it was changed.
	StartType uint32 `json:"startType,omitempty"`
}

// services is what a takeover asks of the SCM and the device, so a test can answer it.
type services interface {
	state(name string) (svc.State, bool, error)
	stop(name string) error
	start(name string) error
	startType(name string) (uint32, error)
	setStartType(name string, startType uint32) error
	deviceHeld() bool
}

// KeepOriginalAt names the file that remembers what a takeover changed.
func (m *Manager) KeepOriginalAt(path string) { m.originalPath = path }

// TakeFromOriginal stops the original's service and unloads the driver it left. [manual] also
// keeps it from starting with Windows, or it takes the driver back at the next boot.
func (m *Manager) TakeFromOriginal(manual bool) error {
	m.takeover.Lock()
	defer m.takeover.Unlock()
	switch reason := Conflict(); reason {
	case ReasonOriginal, ReasonOriginalDriver:
	default:
		return fmt.Errorf("%w: %q", ErrNotOriginals, reason)
	}
	if err := takeFrom(scm{}, m.originalPath, manual); err != nil {
		return err
	}
	if reason := Conflict(); reason != ReasonNone {
		return fmt.Errorf("%w: %s", ErrTaken, reason)
	}
	return nil
}

func takeFrom(services services, path string, manual bool) error {
	state, registered, err := services.state(originalServiceName)
	if err != nil {
		return err
	}
	if registered && state != svc.Stopped {
		if err := stopOriginal(services, path, manual); err != nil {
			return err
		}
	}

	state, registered, err = services.state(originalDriverServiceName)
	if err != nil || !registered || state == svc.Stopped {
		return err
	}
	// Stopped under an open handle, the driver stays in STOP_PENDING until a reboot.
	if services.deviceHeld() {
		return ErrStillHeld
	}
	if err := services.stop(originalDriverServiceName); err != nil {
		return fmt.Errorf("unloading the original's driver: %w", err)
	}
	logging.Printf("split tunnel: the driver of the original client is unloaded")
	return nil
}

func stopOriginal(services services, path string, manual bool) error {
	// A start type changed by an earlier takeover is the one to give back.
	record, err := jsonstore.Read[originalRecord](path)
	if jsonstore.Unreadable(err) {
		return err
	}
	if manual && record.StartType == 0 {
		startType, err := services.startType(originalServiceName)
		if err != nil {
			return err
		}
		if startType != mgr.StartManual {
			record.StartType = startType
		}
	}
	// Written first: a service that dies halfway leaves the way back.
	if err := jsonstore.Save(path, record); err != nil {
		return err
	}
	if err := services.stop(originalServiceName); err != nil {
		return fmt.Errorf("stopping the original's service: %w", err)
	}
	if manual {
		if err := services.setStartType(originalServiceName, mgr.StartManual); err != nil {
			return fmt.Errorf("keeping the original's service from starting with Windows: %w", err)
		}
	}
	logging.Printf("split tunnel: the service of the original client is stopped, by hand only: %t", manual)
	return nil
}

// GiveBackToOriginal unloads our driver and starts the original's service as it was.
func (m *Manager) GiveBackToOriginal() error {
	m.takeover.Lock()
	defer m.takeover.Unlock()
	record, err := jsonstore.Read[originalRecord](m.originalPath)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNothingToGive
	}
	if jsonstore.Unreadable(err) {
		return err
	}
	if err := m.letGo(); err != nil {
		return err
	}
	return giveBack(scm{}, m.originalPath, record)
}

// letGo closes our handle, unless a session or the kill switch has programs in the driver.
func (m *Manager) letGo() error {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.session || len(m.standby) > 0 || !m.emptyLocked() {
		return ErrInUse
	}
	if m.driver != nil {
		err := m.driver.Close()
		m.driver = nil
		return err
	}
	return nil
}

func giveBack(services services, path string, record originalRecord) error {
	state, registered, err := services.state(ServiceName)
	if err != nil {
		return err
	}
	if registered && state != svc.Stopped {
		if err := services.stop(ServiceName); err != nil {
			return fmt.Errorf("unloading our driver: %w", err)
		}
	}
	if record.StartType != 0 {
		if err := services.setStartType(originalServiceName, record.StartType); err != nil {
			return err
		}
	}
	if err := services.start(originalServiceName); err != nil {
		return fmt.Errorf("starting the original's service: %w", err)
	}
	logging.Printf("split tunnel: the service of the original client is started again")
	return os.Remove(path)
}

// originalReturnable answers whether the original's service is still down since a takeover.
func (m *Manager) originalReturnable(manager *mgr.Mgr) bool {
	if m.originalPath == "" {
		return false
	}
	if _, err := os.Stat(m.originalPath); err != nil {
		return false
	}
	state, registered, err := serviceState(manager, originalServiceName)
	return err == nil && registered && state == svc.Stopped
}

type scm struct{}

func (scm) state(name string) (svc.State, bool, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return svc.Stopped, false, err
	}
	defer manager.Disconnect()
	return serviceState(manager, name)
}

func (scm) stop(name string) error                { return winsvc.Stop(name) }
func (scm) start(name string) error               { return winsvc.Start(name) }
func (scm) startType(name string) (uint32, error) { return winsvc.StartType(name) }
func (scm) setStartType(name string, startType uint32) error {
	return winsvc.SetStartType(name, startType)
}

func (scm) deviceHeld() bool {
	handle, err := openDevice()
	if err == nil {
		windows.CloseHandle(handle)
		return false
	}
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}
