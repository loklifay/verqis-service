package winsvc

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// desktopShortcut is the file the package's `DesktopShortcut` component
// creates, named after `ProductName` in windows/installer/Package.en-us.wxl of
// the client.
const desktopShortcut = "Verqis.lnk"

// RemoveDesktopShortcut deletes the shortcut on the shared desktop when it
// starts the executable in directory. The package keeps a shortcut it finds, so
// the one on the desktop may come from an earlier version.
func RemoveDesktopShortcut(directory string) (removed bool, err error) {
	desktop, err := windows.KnownFolderPath(windows.FOLDERID_PublicDesktop, 0)
	if err != nil {
		return false, err
	}
	path := filepath.Join(desktop, desktopShortcut)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	target, ok := linkTarget(data)
	if !ok || !inDirectory(target, directory) {
		return false, nil
	}
	if err := os.Remove(path); err != nil {
		return false, err
	}
	return true, nil
}

// MS-SHLLINK: the local path a shortcut points at, from its LinkInfo.
const (
	linkHeaderSize       = 0x4C
	hasLinkTargetIDList  = 0x1
	hasLinkInfo          = 0x2
	volumeIDAndLocalPath = 0x1
)

// linkTarget reads the local target path of a shell link, preferring the
// Unicode copy when the link carries one. A link without a local path, such as
// one to a share, has no target here.
func linkTarget(data []byte) (string, bool) {
	if len(data) < linkHeaderSize || binary.LittleEndian.Uint32(data) != linkHeaderSize {
		return "", false
	}
	flags := binary.LittleEndian.Uint32(data[0x14:])
	if flags&hasLinkInfo == 0 {
		return "", false
	}
	offset := linkHeaderSize
	if flags&hasLinkTargetIDList != 0 {
		if len(data) < offset+2 {
			return "", false
		}
		offset += 2 + int(binary.LittleEndian.Uint16(data[offset:]))
	}
	if len(data) < offset+0x1C {
		return "", false
	}
	info := data[offset:]
	size := int(binary.LittleEndian.Uint32(info))
	if size < 0x1C || size > len(info) {
		return "", false
	}
	info = info[:size]
	header := binary.LittleEndian.Uint32(info[0x04:])
	if binary.LittleEndian.Uint32(info[0x08:])&volumeIDAndLocalPath == 0 {
		return "", false
	}
	if header >= 0x24 {
		base, okBase := utf16At(info, binary.LittleEndian.Uint32(info[0x1C:]))
		suffix, okSuffix := utf16At(info, binary.LittleEndian.Uint32(info[0x20:]))
		return base + suffix, okBase && okSuffix && base != ""
	}
	base, okBase := ansiAt(info, binary.LittleEndian.Uint32(info[0x10:]))
	suffix, okSuffix := ansiAt(info, binary.LittleEndian.Uint32(info[0x18:]))
	return base + suffix, okBase && okSuffix && base != ""
}

// ansiAt reads a string in the system code page. Anything outside ASCII is
// left undecoded, so such a path never matches and the shortcut is kept.
func ansiAt(info []byte, offset uint32) (string, bool) {
	if int(offset) >= len(info) {
		return "", false
	}
	end := strings.IndexByte(string(info[offset:]), 0)
	if end < 0 {
		return "", false
	}
	return string(info[offset : int(offset)+end]), true
}

func utf16At(info []byte, offset uint32) (string, bool) {
	var units []uint16
	for i := int(offset); i+1 < len(info); i += 2 {
		unit := binary.LittleEndian.Uint16(info[i:])
		if unit == 0 {
			return string(utf16.Decode(units)), true
		}
		units = append(units, unit)
	}
	return "", false
}
