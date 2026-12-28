package splittunnel

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/logging"
	"verqis-service/internal/winsvc"
)

const (
	// FileName is the driver file beside the service executable.
	FileName = "mullvad-split-tunnel.sys"

	// ServiceName is not AmneziaVPNSplitTunnel, which belongs to the original
	// client.
	ServiceName = "VerqisSplitTunnel"

	serviceDisplayName = "Verqis Split Tunnel"

	// symbolicLink is baked into the driver, so one client per machine can use it.
	symbolicLink = `\\.\MULLVADSPLITTUNNEL`
)

var (
	ErrNotInstalled = errors.New("the split tunnel driver is not installed")
	ErrNoDriverFile = errors.New("the split tunnel driver file is missing")
	ErrBadState     = errors.New("the driver is not in a state that accepts this")
	ErrTaken        = errors.New("the split tunnel driver is taken")

	errRegisteredElsewhere = errors.New("the split tunnel driver is registered from another directory")
)

// Driver is an initialized handle to the split tunnel driver. The device is opened
// without sharing, so a second opener fails.
type Driver struct {
	handle windows.Handle
}

// InstallService registers the driver as a demand-start kernel service pointing at
// the copy in [directory], or points the one registered there.
func InstallService(directory string) error {
	path := filepath.Join(directory, FileName)
	if _, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path)); err != nil {
		return fmt.Errorf("%w: %s", ErrNoDriverFile, path)
	}

	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()

	// Not mgr.CreateService: it quotes the path, which the kernel loader does not unquote.
	handle, err := windows.CreateService(
		manager.Handle,
		windows.StringToUTF16Ptr(ServiceName),
		windows.StringToUTF16Ptr(serviceDisplayName),
		windows.SERVICE_ALL_ACCESS,
		windows.SERVICE_KERNEL_DRIVER,
		windows.SERVICE_DEMAND_START,
		windows.SERVICE_ERROR_NORMAL,
		windows.StringToUTF16Ptr(path),
		nil, nil, nil, nil, nil,
	)
	if errors.Is(err, windows.ERROR_SERVICE_EXISTS) {
		return pointServiceAt(manager, path)
	}
	if err != nil {
		return fmt.Errorf("creating %s: %w", ServiceName, err)
	}
	windows.CloseServiceHandle(handle)
	logging.Printf("split tunnel: kernel service registered")
	return nil
}

// driverImage is the file a kernel service loads, as its registration names it.
type driverImage interface {
	imagePath() (string, error)
	setImagePath(path string) error
}

// pointAt moves the registration to the driver at [path]: the service's
// directory changes under it when the MSI takes over from the button's install
// and deletes that directory, or a rollback puts it back.
func pointAt(image driverImage, path string) error {
	registered, err := image.imagePath()
	if err != nil {
		return err
	}
	// The SCM keeps a kernel driver's path in the NT namespace.
	if strings.EqualFold(strings.TrimPrefix(registered, `\??\`), path) {
		return nil
	}
	if err := image.setImagePath(path); err != nil {
		return fmt.Errorf("%w: pointing %s at the driver beside the service: %w", errRegisteredElsewhere, ServiceName, err)
	}
	logging.Printf("split tunnel: the kernel service now loads the driver beside the service")
	return nil
}

func pointServiceAt(manager *mgr.Mgr, path string) error {
	service, err := manager.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer service.Close()
	return pointAt(registeredImage{service}, path)
}

type registeredImage struct{ service *mgr.Service }

func (r registeredImage) imagePath() (string, error) {
	config, err := r.service.Config()
	return config.BinaryPathName, err
}

// setImagePath avoids UpdateConfig, which writes every field back and quotes the path.
func (r registeredImage) setImagePath(path string) error {
	return windows.ChangeServiceConfig(r.service.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE,
		windows.SERVICE_NO_CHANGE, windows.StringToUTF16Ptr(path), nil, nil, nil, nil, nil, nil)
}

// RemoveService stops and unregisters the driver, waiting until it is gone: a
// service only marked for deletion blocks re-creation. The file stays beside
// the executable.
func RemoveService() error {
	if err := winsvc.StopAndDelete(ServiceName); err != nil {
		return err
	}
	logging.Printf("split tunnel: kernel service removed")
	return nil
}

// ServiceInstalled answers whether our own kernel service exists. It says
// nothing about whose driver is loaded — that is [Conflict].
func ServiceInstalled() (bool, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer manager.Disconnect()
	return serviceInstalledOn(manager)
}

// serviceInstalledOn is [ServiceInstalled] over the caller's SCM connection.
func serviceInstalledOn(manager *mgr.Mgr) (bool, error) {
	service, err := manager.OpenService(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	service.Close()
	return true, nil
}

// Open starts the kernel service on the driver in [directory], opens the device
// and initializes the driver. One restart and retry releases a handle left by a
// dead process, as in the original.
func Open(directory string) (*boundedDriver, error) {
	if err := startBeside(directory, pointBeside, startService); err != nil {
		return nil, err
	}

	handle, err := openDevice()
	if err != nil {
		logging.Printf("split tunnel: the device did not open, restarting the driver")
		if restartErr := winsvc.Restart(ServiceName); restartErr != nil {
			return nil, restartErr
		}
		if handle, err = openDevice(); err != nil {
			return nil, err
		}
	}

	driver := newBoundedDriver(&Driver{handle: handle})
	if err = driver.initialize(); err != nil {
		driver.Close()
		return nil, err
	}
	return driver, nil
}

func (d *Driver) Close() error {
	if d.handle == windows.InvalidHandle {
		return nil
	}
	handle := d.handle
	d.handle = windows.InvalidHandle
	return windows.CloseHandle(handle)
}

func (d *Driver) State() (State, error) {
	var answer int64
	returned, err := d.control(ioctlGetState, nil, (*byte)(unsafe.Pointer(&answer)), uint32(unsafe.Sizeof(answer)))
	if err != nil {
		return StateUnknown, err
	}
	if returned == 0 {
		return StateUnknown, errors.New("GET_STATE answered with nothing")
	}
	return State(answer), nil
}

// Reset takes the driver back to the state it was in before anyone configured
// it, including releasing the WFP handles it holds.
func (d *Driver) Reset() error {
	_, err := d.control(ioctlReset, nil, nil, 0)
	return err
}

// SetApplications replaces the whole list.
func (d *Driver) SetApplications(devicePaths []string) error {
	state, err := d.State()
	if err != nil {
		return err
	}
	if state != StateReady && state != StateRunning {
		return fmt.Errorf("%w: %s cannot take a configuration", ErrBadState, state)
	}

	blob, err := ConfigurationBlob(devicePaths)
	if err != nil {
		return err
	}
	_, err = d.control(ioctlSetConfiguration, blob, nil, 0)
	return err
}

// ClearConfiguration puts the driver back into passive mode.
func (d *Driver) ClearConfiguration() error {
	_, err := d.control(ioctlClearConfiguration, nil, nil, 0)
	return err
}

// RegisterProcesses seeds the driver with the running tree. Accepted only when initialized.
func (d *Driver) RegisterProcesses(processes []Process) error {
	blob, err := ProcessBlob(processes)
	if err != nil {
		return err
	}
	if _, err = d.control(ioctlRegisterProcesses, blob, nil, 0); err != nil {
		return err
	}
	logging.Printf("split tunnel: %d processes registered", len(processes))
	return nil
}

// RegisterAddresses tells the driver which address sockets move from and to.
func (d *Driver) RegisterAddresses(addresses Addresses) error {
	blob, err := AddressBlob(addresses)
	if err != nil {
		return err
	}
	_, err = d.control(ioctlRegisterIPAddresses, blob, nil, 0)
	return err
}

// SplitsProcess asks whether the driver splits a process. It answers
// ERROR_INVALID_HANDLE for one it does not track.
func (d *Driver) SplitsProcess(id uint32) (bool, error) {
	request := uint64(id)
	answer := make([]byte, QueryAnswerSize)
	returned, err := d.control(
		ioctlQueryProcess,
		(*[8]byte)(unsafe.Pointer(&request))[:],
		&answer[0],
		uint32(len(answer)),
	)
	if errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return SplitFrom(answer[:returned])
}

// initialize brings a fresh device to StateInitialized, resetting a driver someone
// else configured.
func (d *Driver) initialize() error {
	state, err := d.State()
	if err != nil {
		return err
	}
	if state >= StateInitialized {
		logging.Printf("split tunnel: found the driver %s, resetting", state)
		if err = d.Reset(); err != nil {
			return err
		}
		if state, err = d.State(); err != nil {
			return err
		}
		if state >= StateInitialized {
			return fmt.Errorf("%w: still %s after a reset", ErrBadState, state)
		}
	}

	if _, err = d.control(ioctlInitialize, nil, nil, 0); err != nil {
		return fmt.Errorf("initializing the driver: %w", err)
	}
	if state, err = d.State(); err != nil {
		return err
	}
	logging.Printf("split tunnel: driver %s", state)
	return nil
}

func (d *Driver) control(code uint32, in []byte, out *byte, outSize uint32) (uint32, error) {
	if d.handle == windows.InvalidHandle {
		return 0, ErrNotInstalled
	}
	var input *byte
	if len(in) > 0 {
		input = &in[0]
	}
	var returned uint32
	err := windows.DeviceIoControl(
		d.handle, code,
		input, uint32(len(in)),
		out, outSize,
		&returned, nil,
	)
	if err != nil {
		return 0, fmt.Errorf("ioctl %#x: %w", code, err)
	}
	return returned, nil
}

func openDevice() (windows.Handle, error) {
	// No sharing: two writers of the configuration would overwrite each other.
	return windows.CreateFile(
		windows.StringToUTF16Ptr(symbolicLink),
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0, nil,
		windows.OPEN_EXISTING,
		0, 0,
	)
}

// pointBeside points a registered kernel service at the driver in [directory],
// when there is one there to point at.
func pointBeside(directory string) error {
	path := filepath.Join(directory, FileName)
	if _, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path)); err != nil {
		return nil
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	err = pointServiceAt(manager, path)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	return err
}

// startBeside starts the kernel service unless it is known to load a driver
// other than the one in [directory]: an old image, or none once its directory
// is gone. A registration that could not be read is started as it is.
func startBeside(directory string, point func(string) error, start func() error) error {
	if err := point(directory); err != nil {
		if errors.Is(err, errRegisteredElsewhere) {
			return err
		}
		logging.Printf("split tunnel: %v", err)
	}
	return start()
}

func startService() error {
	err := winsvc.Start(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ErrNotInstalled
	}
	return err
}
