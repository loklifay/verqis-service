package splittunnel

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Daemons whose presence means the driver is not ours. They are never stopped or deleted.
const (
	mullvadServiceName = "MullvadVPN"

	// The original's daemon, not its kernel service. It holds the device from boot to shutdown.
	originalServiceName = "AmneziaVPN-service"

	// Survives its daemon. Demand-start, so only the daemon loads it again.
	originalDriverServiceName = "AmneziaVPNSplitTunnel"
)

// Kernel services that can pin the driver image after their device is gone, leaving
// them in STOP_PENDING for good.
var unloadableServices = []string{originalDriverServiceName, ServiceName}

// Conflict looks for a reason not to use the driver, whose single configuration
// cannot be shared between clients.
func Conflict() Reason {
	manager, err := mgr.Connect()
	if err != nil {
		return ReasonNoAccess
	}
	defer manager.Disconnect()
	return conflictOn(manager)
}

// conflictOn is [Conflict] over the caller's SCM connection.
func conflictOn(manager *mgr.Mgr) Reason {
	// A slice, so which owner is named first does not vary.
	for _, owner := range []struct {
		service string
		reason  Reason
	}{
		{mullvadServiceName, ReasonMullvad},
		{originalServiceName, ReasonOriginal},
	} {
		state, registered, err := serviceState(manager, owner.service)
		if err != nil {
			return ReasonNoAccess
		}
		if registered && state != svc.Stopped {
			return owner.reason
		}
	}

	// After the named owners, as a daemon can be stopped and a reboot cannot be asked for.
	for _, name := range unloadableServices {
		state, registered, err := serviceState(manager, name)
		if err != nil {
			return ReasonNoAccess
		}
		if registered && state == svc.StopPending {
			return ReasonUnloading
		}
	}

	device, err := probeDevice()
	switch {
	case err != nil:
		return ReasonNoAccess
	case device == deviceAbsent:
		return ReasonNone
	case device == deviceUnloading:
		return ReasonUnloading
	}

	ours, _, err := serviceState(manager, ServiceName)
	if err != nil {
		return ReasonNoAccess
	}
	originals, _, err := serviceState(manager, originalDriverServiceName)
	if err != nil {
		return ReasonNoAccess
	}
	return loadedBy(ours, originals)
}

// loadedBy names whose kernel service has the driver loaded. Ours merely registered does not:
// the original's then holds the one device, and ours cannot start.
func loadedBy(ours, originals svc.State) Reason {
	switch {
	case ours != svc.Stopped:
		return ReasonNone
	case originals == svc.Running:
		return ReasonOriginalDriver
	default:
		return ReasonForeign
	}
}

// serviceState answers what [name] is doing and whether it is registered at
// all. Registration alone is no conflict, the original leaves services behind.
func serviceState(manager *mgr.Mgr, name string) (svc.State, bool, error) {
	service, err := manager.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return svc.Stopped, false, nil
	}
	if err != nil {
		return svc.Stopped, false, err
	}
	defer service.Close()

	status, err := service.Query()
	if err != nil {
		// Registered but silent counts as taken.
		return svc.Running, true, nil
	}
	return status.State, true, nil
}

type deviceState int

const (
	deviceAbsent deviceState = iota
	devicePresent

	// The link remains but the device is gone, waiting for a handle to close.
	deviceUnloading
)

// probeDevice opens the link with no access, so it disturbs no owner. A sharing
// violation means another process has it.
func probeDevice() (deviceState, error) {
	handle, err := windows.CreateFile(
		windows.StringToUTF16Ptr(symbolicLink),
		0, 0, nil,
		windows.OPEN_EXISTING,
		0, 0,
	)
	switch {
	case err == nil:
		windows.CloseHandle(handle)
		return devicePresent, nil
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND),
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return deviceAbsent, nil
	case errors.Is(err, windows.ERROR_NO_SUCH_DEVICE):
		return deviceUnloading, nil
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION),
		errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return devicePresent, nil
	default:
		return deviceAbsent, err
	}
}
