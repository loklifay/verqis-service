package tunnel

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"golang.org/x/sys/windows"

	"verqis-service/internal/killswitch"
	"verqis-service/internal/splittunnel"
	"verqis-service/internal/wfp"
	"verqis-service/internal/winsvc"
)

func lastSessionPath(data string) string { return filepath.Join(data, "session.dpapi") }

// The filters name the programs themselves, so nothing marks them.
func newAppBlock(*splittunnel.Manager) *killswitch.AppBlock { return killswitch.NewAppBlock(nil) }

func newKillSwitchFilters(splitter *splittunnel.Manager) killswitch.Filters {
	return &killswitch.WindowsFilters{Tracker: splitter}
}

func sinceBoot() time.Duration { return windows.DurationSinceBoot() }

func watchKillSwitchFilters(changed func()) (func(), error) {
	watch, err := wfp.WatchDeletions("Verqis kill switch watch", "Notices filters deleted from the kill switch", changed)
	if err != nil {
		return nil, err
	}
	return watch.Close, nil
}

// The other sets go with the session of WFP that installed them, not with a command.
func restandFilters() {}

// dataDescriptor gives LocalSystem and administrators full access with a
// protected DACL. The owner is not set, which would need a privilege
// `verqis-service run` lacks.
const dataDescriptor = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// PresetDataDirectory points amneziawg-windows at our directory: its default,
// %ProgramFiles%\AmneziaWG\Data, is shared with the original client. Called in
// every process that touches conf, as the setting is per process.
func PresetDataDirectory() (string, error) {
	root, err := winsvc.DataRoot()
	if err != nil {
		return "", err
	}
	for _, path := range []string{filepath.Dir(root), root} {
		if err = createDataDirectory(path); err != nil {
			return "", fmt.Errorf("preparing %s: %w", path, err)
		}
	}
	conf.PresetRootDirectory(root)
	return root, nil
}

// createDataDirectory makes the directory closed to all but the service. An
// existing one is accepted only if a privileged account owns it and it is no
// reparse point, as its owner could tamper with what the service trusts there.
func createDataDirectory(path string) error {
	descriptor, err := windows.SecurityDescriptorFromString(dataDescriptor)
	if err != nil {
		return err
	}
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}

	err = windows.CreateDirectory(path16, &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	})
	switch {
	case err == nil:
		return nil
	case !errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return err
	}

	attributes, err := windows.GetFileAttributes(path16)
	if err != nil {
		return err
	}
	if attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("the data directory is a file")
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("the data directory is a link")
	}
	if err = ensurePrivilegedOwner(path); err != nil {
		return err
	}

	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}

func ensurePrivilegedOwner(path string) error {
	current, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := current.Owner()
	if err != nil {
		return err
	}
	if !privilegedOwner(owner) {
		return fmt.Errorf("the data directory belongs to %s, not to the service", owner)
	}
	return nil
}

func privilegedOwner(owner *windows.SID) bool {
	return owner != nil &&
		(owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}
