package winsvc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrFolderExposed means an account below administrators can put its own file
// where the service, running as LocalSystem, takes its executables from.
var ErrFolderExposed = errors.New("the service directory is open to accounts that are not administrators")

// installDescriptor leaves users read and execute: the window lives beside the
// service.
const installDescriptor = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

const (
	fileWriteData    = 0x0002
	fileAppendData   = 0x0004
	fileDeleteChild  = 0x0040
	accessDelete     = 0x00010000
	accessWriteDac   = 0x00040000
	accessWriteOwner = 0x00080000
	genericAll       = 0x10000000
	genericWrite     = 0x40000000
)

// replacing is what lets an account change an entry of the directory or the
// directory itself: on a directory the first two bits add files and folders.
const replacing = fileWriteData | fileAppendData | fileDeleteChild | accessDelete |
	accessWriteDac | accessWriteOwner | genericWrite | genericAll

// renaming is what lets an account move the directory away from under an
// ancestor and put its own in its place.
const renaming = fileDeleteChild | accessDelete | accessWriteDac | accessWriteOwner | genericAll

// trustedInstaller owns Program Files and the system directories.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// ProtectInstallDirectory closes directory to accounts below administrators
// where it is open to them. One a non-privileged account owns cannot be closed
// against it, nor one whose ancestor lets such an account rename it away.
func ProtectInstallDirectory(directory string) error {
	opening, err := exposure(directory)
	if err != nil || opening == "" {
		return err
	}
	if err = closeDirectory(directory); err != nil {
		return fmt.Errorf("%w: %s, and it could not be closed: %v", ErrFolderExposed, opening, err)
	}
	if opening, err = exposure(directory); err != nil || opening == "" {
		return err
	}
	return fmt.Errorf("%w: %s", ErrFolderExposed, opening)
}

// exposure names the first opening it finds, or nothing.
func exposure(directory string) (string, error) {
	directory, err := filepath.Abs(directory)
	if err != nil {
		return "", err
	}
	attributes, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(directory))
	if err != nil {
		return "", err
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return directory + " is a link", nil
	}

	if opening, err := openTo(directory, replacing); err != nil || opening != "" {
		return opening, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if opening, err := openTo(filepath.Join(directory, entry.Name()), replacing); err != nil || opening != "" {
			return opening, err
		}
	}
	for ancestor := filepath.Dir(directory); ; ancestor = filepath.Dir(ancestor) {
		if opening, err := openTo(ancestor, renaming); err != nil || opening != "" {
			return opening, err
		}
		if filepath.Dir(ancestor) == ancestor {
			return "", nil
		}
	}
}

// openTo names a non-privileged owner, who may rewrite the DACL at will, or an
// allowing entry that grants a non-privileged account any of rights. Denying
// entries are not weighed, so an opening may be named that a denial closes.
func openTo(path string, rights uint32) (string, error) {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	if !privileged(owner) {
		return fmt.Sprintf("%s belongs to %s", path, owner), nil
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return "", err
	}
	if dacl == nil {
		return path + " has no DACL, which lets everyone in", nil
	}
	for index := range uint32(dacl.AceCount) {
		var entry *windows.ACCESS_ALLOWED_ACE
		if err = windows.GetAce(dacl, index, &entry); err != nil {
			return "", err
		}
		if entry.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			entry.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 ||
			uint32(entry.Mask)&rights == 0 {
			continue
		}
		account := (*windows.SID)(unsafe.Pointer(&entry.SidStart))
		if !privileged(account) {
			return fmt.Sprintf("%s lets %s change it (0x%x)", path, account, uint32(entry.Mask)), nil
		}
	}
	return "", nil
}

func privileged(account *windows.SID) bool {
	return account != nil &&
		(account.IsWellKnown(windows.WinLocalSystemSid) ||
			account.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
			account.String() == trustedInstaller)
}

// closeDirectory replaces the DACL only under a privileged owner: any other
// keeps the right to open it again. Inherited entries below are rewritten with it.
func closeDirectory(directory string) error {
	current, err := windows.GetNamedSecurityInfo(directory, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := current.Owner()
	if err != nil {
		return err
	}
	if !privileged(owner) {
		return fmt.Errorf("it belongs to %s", owner)
	}
	descriptor, err := windows.SecurityDescriptorFromString(installDescriptor)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(directory, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}
