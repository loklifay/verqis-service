package pipe

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// How often a busy or not-yet-there pipe is tried again while [Dial] waits.
const dialRetry = 50 * time.Millisecond

// Dial opens the service pipe at identification level so the service can read the
// caller's token, as namedpipe.DialTimeout opens it anonymously. Write access is
// FILE_WRITE_DATA alone, as GENERIC_WRITE asks to create an instance.
func Dial(timeout time.Duration) (*os.File, error) {
	return dial(Path, timeout)
}

func dial(path string, timeout time.Duration) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	for {
		handle, err := windows.CreateFile(
			name,
			windows.GENERIC_READ|windows.FILE_WRITE_DATA,
			0, nil,
			windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION,
			0,
		)
		if err == nil {
			return os.NewFile(uintptr(handle), path), nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) &&
			!errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(dialRetry)
	}
}

// ErrNotTheService is a pipe of the service's name that LocalSystem or the
// administrators did not create: a squatter, while the service is stopped.
var ErrNotTheService = errors.New("the pipe was not created by the service")

// CheckOwner refuses a pipe a squatter holds. The window makes the same check
// before it trusts the pipe.
func CheckOwner(connection *os.File) error {
	descriptor, err := windows.GetSecurityInfo(
		windows.Handle(connection.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) ||
		owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return nil
	}
	return ErrNotTheService
}
