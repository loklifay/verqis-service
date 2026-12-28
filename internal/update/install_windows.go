package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"verqis-service/internal/crashes"
	"verqis-service/internal/logging"
	"verqis-service/internal/winsvc"
)

const clientName = "verqis_client.exe"

func releaseKeys() []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, 0, len(PublicKeys))
	for _, text := range PublicKeys {
		key, err := base64.StdEncoding.DecodeString(text)
		if err == nil && len(key) == ed25519.PublicKeySize {
			keys = append(keys, key)
		}
	}
	return keys
}

// ForThisMachine installs the release of [Platform].
func ForThisMachine() (*Installer, error) {
	directory, err := Directory()
	if err != nil {
		return nil, err
	}
	return &Installer{
		Keys:      releaseKeys(),
		Directory: directory,
		Platform:  Platform(),
		Installed: installedVersion,
		Client:    HTTPClient(),
		Launch:    launchInstaller,
	}, nil
}

// Directory is where [ForThisMachine] keeps the download and the marker.
func Directory() (string, error) {
	root, err := winsvc.DataRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "update"), nil
}

// InstallLogDirectory keeps the Burn logs of the installs this service starts,
// closed as the rest of its data: a SYSTEM installer must not write where a user
// could plant a link.
func InstallLogDirectory() (string, error) {
	root, err := winsvc.DataRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "install-logs"), nil
}

// installLog names this run's log after making room: two runs before it stay.
func installLog() (string, error) {
	directory, err := InstallLogDirectory()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	if err := crashes.PruneInstalls(directory, 2); err != nil {
		logging.Printf("update: older install logs stay: %v", err)
	}
	return filepath.Join(directory, crashes.InstallLogName(time.Now())), nil
}

// installedVersion is the version resource of the client beside the service.
func installedVersion() (Version, error) {
	executable, err := os.Executable()
	if err != nil {
		return Version{}, err
	}
	path := filepath.Join(winsvc.ClientDirectory(executable), clientName)
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil {
		return Version{}, err
	}
	info := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&info[0])); err != nil {
		return Version{}, err
	}
	var fixed *windows.VS_FIXEDFILEINFO
	length := uint32(unsafe.Sizeof(*fixed))
	if err := windows.VerQueryValue(unsafe.Pointer(&info[0]), `\`, unsafe.Pointer(&fixed), &length); err != nil {
		return Version{}, err
	}
	return Version{
		int(fixed.FileVersionMS >> 16),
		int(fixed.FileVersionMS & 0xffff),
		int(fixed.FileVersionLS >> 16),
		int(fixed.FileVersionLS & 0xffff),
	}, nil
}

// launchInstaller starts the bundle quietly and detached: it stops this service
// first, so how it ended is heard only of an install that never got that far.
func launchInstaller(path string) (<-chan error, error) {
	arguments := []string{"/quiet", "/norestart"}
	if log, err := installLog(); err == nil {
		arguments = append(arguments, "/log", log)
	} else {
		logging.Printf("update: the installer runs without a log of its own: %v", err)
	}
	command := exec.Command(path, arguments...)
	command.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	ended := make(chan error, 1)
	go func() { ended <- command.Wait() }()
	return ended, nil
}

// RaiseClient starts the client in [caller]'s session as the user signed in
// there, whose window the installer closed, and answers whether it started.
func RaiseClient(caller Caller) (bool, error) {
	executable, err := os.Executable()
	if err != nil {
		return false, err
	}
	directory := winsvc.ClientDirectory(executable)
	path := filepath.Join(directory, clientName)

	var token windows.Token
	if err := windows.WTSQueryUserToken(caller.Session, &token); err != nil {
		return false, fmt.Errorf("no user in session %d: %w", caller.Session, err)
	}
	defer token.Close()
	if caller.User != "" {
		user, err := token.GetTokenUser()
		if err != nil {
			return false, err
		}
		if user.User.Sid.String() != caller.User {
			return false, ErrOtherUser
		}
	}

	var environment *uint16
	if err := windows.CreateEnvironmentBlock(&environment, token, false); err != nil {
		return false, err
	}
	defer func() { _ = windows.DestroyEnvironmentBlock(environment) }()

	commandLine, err := windows.UTF16PtrFromString(syscall.EscapeArg(path))
	if err != nil {
		return false, err
	}
	workingDirectory, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return false, err
	}
	desktop, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return false, err
	}
	startup := windows.StartupInfo{Desktop: desktop}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	var process windows.ProcessInformation
	if err := windows.CreateProcessAsUser(
		token, nil, commandLine, nil, nil, false,
		windows.CREATE_UNICODE_ENVIRONMENT, environment, workingDirectory,
		&startup, &process,
	); err != nil {
		return false, err
	}
	return true, errors.Join(windows.CloseHandle(process.Thread), windows.CloseHandle(process.Process))
}

// InstalledVersion is the version the log compares a finished install against.
func InstalledVersion() (Version, error) { return installedVersion() }
