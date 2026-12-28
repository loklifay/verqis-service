package zapret

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/winsvc"
)

// driverService is the name WinDivert registers its driver under, the same
// for every program that ships it.
const driverService = "WinDivert"

// Directory is the component's place under the service's hardened data root.
func Directory() (string, error) {
	root, err := winsvc.DataRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "zapret2"), nil
}

// SweepCapture has nothing to sweep on Windows: WinDivert's filter dies with
// the process that opened it.
func SweepCapture() error { return nil }

// RemoveDriver stops and deletes the WinDivert kernel service when its image
// lies under [directory]. Another program's WinDivert is left alone.
func RemoveDriver(directory string) error {
	image, err := driverImage()
	if err != nil || image == "" {
		return err
	}
	if !within(image, directory) {
		return nil
	}
	return winsvc.StopAndDelete(driverService)
}

func driverImage() (string, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(driverService)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer service.Close()
	config, err := service.Config()
	if err != nil {
		return "", err
	}
	return config.BinaryPathName, nil
}

// within compares the kernel's spelling of a path, `\??\C:\...`, with a plain one.
func within(image, directory string) bool {
	image = strings.TrimPrefix(strings.Trim(image, `"`), `\??\`)
	relative, err := filepath.Rel(strings.ToLower(filepath.Clean(directory)), strings.ToLower(filepath.Clean(image)))
	return err == nil && relative != "." && !strings.HasPrefix(relative, "..")
}
