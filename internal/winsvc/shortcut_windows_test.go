package winsvc

import (
	"encoding/binary"
	"os"
	"testing"
	"unicode/utf16"
)

// The two links were written in Windows Sandbox: the first by Windows Installer
// from the package, the second by WScript.Shell for a copy unpacked elsewhere.
func TestLinkTargetReadsWhatTheShortcutStarts(t *testing.T) {
	for file, want := range map[string]string{
		"testdata/installed.lnk": `C:\Program Files\Verqis\verqis_client.exe`,
		"testdata/portable.lnk":  `C:\Users\WDAGUtilityAccount\Downloads\Verqis\verqis_client.exe`,
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := linkTarget(data); !ok || got != want {
			t.Errorf("linkTarget(%s) = %q, %v, want %q", file, got, ok, want)
		}
	}
}

func TestLinkTargetPrefersTheUnicodePath(t *testing.T) {
	const path = `C:\Program Files\Верqis\verqis_client.exe`
	if got, ok := linkTarget(unicodeLink(path)); !ok || got != path {
		t.Errorf("linkTarget = %q, %v, want %q", got, ok, path)
	}
}

func TestLinkTargetRejectsATruncatedLink(t *testing.T) {
	data, err := os.ReadFile("testdata/installed.lnk")
	if err != nil {
		t.Fatal(err)
	}
	for size := range len(data) {
		if target, ok := linkTarget(data[:size]); ok && target != `C:\Program Files\Verqis\verqis_client.exe` {
			t.Fatalf("a link cut at %d bytes points at %q", size, target)
		}
	}
	if _, ok := linkTarget([]byte("not a link at all, but long enough to have a header in it......")); ok {
		t.Error("a file that is not a link had a target")
	}
}

// unicodeLink is a link with no ID list and a LinkInfo whose header carries
// the Unicode offsets, which the shell writes for a path outside the code page.
func unicodeLink(path string) []byte {
	header := make([]byte, linkHeaderSize)
	binary.LittleEndian.PutUint32(header, linkHeaderSize)
	binary.LittleEndian.PutUint32(header[0x14:], hasLinkInfo)

	units := utf16.Encode([]rune(path))
	info := make([]byte, 0x24)
	ansi := uint32(len(info))
	info = append(info, 0)
	unicode := uint32(len(info))
	for _, unit := range units {
		info = binary.LittleEndian.AppendUint16(info, unit)
	}
	info = binary.LittleEndian.AppendUint16(info, 0)
	suffix := uint32(len(info))
	info = binary.LittleEndian.AppendUint16(info, 0)

	binary.LittleEndian.PutUint32(info[0x00:], uint32(len(info)))
	binary.LittleEndian.PutUint32(info[0x04:], 0x24)
	binary.LittleEndian.PutUint32(info[0x08:], volumeIDAndLocalPath)
	binary.LittleEndian.PutUint32(info[0x10:], ansi)
	binary.LittleEndian.PutUint32(info[0x18:], ansi)
	binary.LittleEndian.PutUint32(info[0x1C:], unicode)
	binary.LittleEndian.PutUint32(info[0x20:], suffix)
	return append(header, info...)
}
