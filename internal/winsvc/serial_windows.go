package winsvc

import (
	"errors"
	"fmt"
	"runtime"
	"time"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
)

// installMutex is one per machine: the window's button and the MSI each start
// their own elevated process, and a button pressed again while the first one
// still runs starts another.
const installMutex = `Global\VerqisServiceInstall`

// installWait outlasts every step of an install, each of them bounded.
const installWait = 5 * time.Minute

// Serialized runs [act] while no other process on the machine runs one: two
// installs would share the staged and set-aside directories, the registration
// and the client's record.
func Serialized(act func() error) error {
	return serializedBy(installMutex, installWait, act)
}

func serializedBy(name string, wait time.Duration, act func() error) (err error) {
	// A mutex belongs to the thread that took it, and only that one releases it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// SYNCHRONIZE alone, which the default DACLs of an elevated administrator and of SYSTEM grant each other.
	mutex, err := windows.CreateMutexEx(nil, windows.StringToUTF16Ptr(name), 0, windows.SYNCHRONIZE)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("the install lock did not open: %w", err)
	}
	defer windows.CloseHandle(mutex)
	event, err := windows.WaitForSingleObject(mutex, uint32(wait.Milliseconds()))
	switch {
	case err != nil:
		return fmt.Errorf("the install lock was not taken: %w", err)
	case event == uint32(windows.WAIT_TIMEOUT):
		return fmt.Errorf("another install still runs after %v", wait)
	case event == windows.WAIT_ABANDONED:
		logging.Printf("install: the install before ended without finishing")
	}
	defer func() {
		if releaseErr := windows.ReleaseMutex(mutex); releaseErr != nil {
			err = errors.Join(err, fmt.Errorf("the install lock was not let go: %w", releaseErr))
		}
	}()
	return act()
}
