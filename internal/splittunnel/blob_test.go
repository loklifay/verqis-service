package splittunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"unicode/utf16"
)

func drives(mapping map[string]string) DriveResolver {
	return func(letter string) (string, error) {
		device, ok := mapping[letter]
		if !ok {
			return "", fmt.Errorf("no device for %q", letter)
		}
		return device, nil
	}
}

var testDrives = drives(map[string]string{
	"C:": `\Device\HarddiskVolume3`,
	"D:": `\Device\HarddiskVolume4`,
})

func decodeUTF16(t *testing.T, raw []byte) string {
	t.Helper()
	if len(raw)%2 != 0 {
		t.Fatalf("a UTF-16 string cannot be %d bytes", len(raw))
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(units))
}

func TestControlCodesMatchTheHeader(t *testing.T) {
	// Written out: recomputing the macro would not catch a typo.
	for _, entry := range []struct {
		name string
		got  uint32
		want uint32
	}{
		{"INITIALIZE", ioctlInitialize, 0x80000007},
		{"DEQUEUE_EVENT", ioctlDequeueEvent, 0x80000008},
		{"REGISTER_PROCESSES", ioctlRegisterProcesses, 0x8000000C},
		{"REGISTER_IP_ADDRESSES", ioctlRegisterIPAddresses, 0x80000010},
		{"GET_IP_ADDRESSES", ioctlGetIPAddresses, 0x80000014},
		{"SET_CONFIGURATION", ioctlSetConfiguration, 0x80000018},
		{"GET_CONFIGURATION", ioctlGetConfiguration, 0x8000001C},
		{"CLEAR_CONFIGURATION", ioctlClearConfiguration, 0x80000023},
		{"GET_STATE", ioctlGetState, 0x80000024},
		{"QUERY_PROCESS", ioctlQueryProcess, 0x80000028},
		{"ST_RESET", ioctlReset, 0x8000002F},
	} {
		if entry.got != entry.want {
			t.Errorf("%s = %#x, want %#x", entry.name, entry.got, entry.want)
		}
	}
}

func TestMethodNeitherCodesAreTheThreeThatTakeNoBuffer(t *testing.T) {
	buffered := []uint32{
		ioctlDequeueEvent, ioctlRegisterProcesses, ioctlRegisterIPAddresses,
		ioctlGetIPAddresses, ioctlSetConfiguration, ioctlGetConfiguration,
		ioctlGetState, ioctlQueryProcess,
	}
	for _, code := range buffered {
		if code&3 != methodBuffered {
			t.Errorf("%#x is not METHOD_BUFFERED", code)
		}
	}
	for _, code := range []uint32{ioctlInitialize, ioctlClearConfiguration, ioctlReset} {
		if code&3 != methodNeither {
			t.Errorf("%#x is not METHOD_NEITHER", code)
		}
	}
}

func TestConfigurationBlobLayout(t *testing.T) {
	paths := []string{`\Device\HarddiskVolume3\a.exe`, `\Device\HarddiskVolume4\b.exe`}

	blob, err := ConfigurationBlob(paths)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	stringsAt := configurationHeaderSize + configurationEntrySize*len(paths)
	if got := binary.LittleEndian.Uint64(blob[0:]); got != 2 {
		t.Errorf("NumEntries = %d, want 2", got)
	}
	if got := binary.LittleEndian.Uint64(blob[sizeT:]); got != uint64(len(blob)) {
		t.Errorf("TotalLength = %d, want %d", got, len(blob))
	}

	for i, want := range paths {
		entry := configurationHeaderSize + configurationEntrySize*i
		offset := binary.LittleEndian.Uint64(blob[entry:])
		length := binary.LittleEndian.Uint16(blob[entry+sizeT:])

		if int(length) != 2*len([]rune(want)) {
			t.Errorf("entry %d length = %d bytes, want %d", i, length, 2*len(want))
		}
		start := stringsAt + int(offset)
		if got := decodeUTF16(t, blob[start:start+int(length)]); got != want {
			t.Errorf("entry %d = %q, want %q", i, got, want)
		}
	}
}

func TestConfigurationBlobRefusesAnEmptyList(t *testing.T) {
	for _, list := range [][]string{nil, {}, {"", ""}} {
		if _, err := ConfigurationBlob(list); !errors.Is(err, ErrNoApplications) {
			t.Errorf("ConfigurationBlob(%v) = %v, want ErrNoApplications", list, err)
		}
	}
}

func TestConfigurationBlobKeepsNonASCIINames(t *testing.T) {
	blob, err := ConfigurationBlob([]string{`\Device\HarddiskVolume3\Программа.exe`})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	stringsAt := configurationHeaderSize + configurationEntrySize
	length := binary.LittleEndian.Uint16(blob[configurationHeaderSize+sizeT:])
	got := decodeUTF16(t, blob[stringsAt:stringsAt+int(length)])

	if got != `\Device\HarddiskVolume3\Программа.exe` {
		t.Fatalf("got %q", got)
	}
}

func TestProcessBlobLayout(t *testing.T) {
	processes := []Process{
		{ID: 4, ParentID: 0, DevicePath: `\Device\HarddiskVolume3\one.exe`},
		{ID: 1234, ParentID: 4, DevicePath: ""},
		{ID: 5678, ParentID: 1234, DevicePath: `\Device\HarddiskVolume3\two.exe`},
	}

	blob, err := ProcessBlob(processes)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	stringsAt := processHeaderSize + processEntrySize*len(processes)
	if got := binary.LittleEndian.Uint64(blob[0:]); got != 3 {
		t.Errorf("NumEntries = %d, want 3", got)
	}
	if got := binary.LittleEndian.Uint64(blob[sizeT:]); got != uint64(len(blob)) {
		t.Errorf("TotalLength = %d, want %d", got, len(blob))
	}

	for i, process := range processes {
		entry := processHeaderSize + processEntrySize*i
		if got := binary.LittleEndian.Uint64(blob[entry:]); got != uint64(process.ID) {
			t.Errorf("entry %d id = %d, want %d", i, got, process.ID)
		}
		if got := binary.LittleEndian.Uint64(blob[entry+sizeT:]); got != uint64(process.ParentID) {
			t.Errorf("entry %d parent = %d, want %d", i, got, process.ParentID)
		}

		offset := binary.LittleEndian.Uint64(blob[entry+2*sizeT:])
		length := binary.LittleEndian.Uint16(blob[entry+3*sizeT:])
		if process.DevicePath == "" {
			if offset != 0 || length != 0 {
				t.Errorf("entry %d without an image has offset %d length %d", i, offset, length)
			}
			continue
		}
		start := stringsAt + int(offset)
		if got := decodeUTF16(t, blob[start:start+int(length)]); got != process.DevicePath {
			t.Errorf("entry %d = %q, want %q", i, got, process.DevicePath)
		}
	}
}

// The bytes are written out by hand: the driver reads them, not this package.
func TestBothBlobsMatchTheDriversBytes(t *testing.T) {
	configuration, err := ConfigurationBlob([]string{"a", "", "😀"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantConfiguration := []byte{
		2, 0, 0, 0, 0, 0, 0, 0, 54, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0,
		2, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
		'a', 0, 0x3d, 0xd8, 0x00, 0xde,
	}
	if !bytes.Equal(configuration, wantConfiguration) {
		t.Errorf("configuration = % x, want % x", configuration, wantConfiguration)
	}

	processes, err := ProcessBlob([]Process{
		{ID: 4, DevicePath: "a"},
		{ID: 5, ParentID: 4},
		{ID: 6, ParentID: 5, DevicePath: "😀"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantProcesses := []byte{
		3, 0, 0, 0, 0, 0, 0, 0, 118, 0, 0, 0, 0, 0, 0, 0,
		4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0,
		5, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		6, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0,
		2, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
		'a', 0, 0x3d, 0xd8, 0x00, 0xde,
	}
	if !bytes.Equal(processes, wantProcesses) {
		t.Errorf("processes = % x, want % x", processes, wantProcesses)
	}
}

func TestProcessBlobRefusesAnEmptySnapshot(t *testing.T) {
	if _, err := ProcessBlob(nil); !errors.Is(err, ErrNoProcesses) {
		t.Fatalf("ProcessBlob(nil) = %v, want ErrNoProcesses", err)
	}
}

func TestAddressBlobWritesBothFamilies(t *testing.T) {
	blob, err := AddressBlob(Addresses{
		TunnelV4:   netip.MustParseAddr("10.8.1.2"),
		InternetV4: netip.MustParseAddr("192.168.1.10"),
		TunnelV6:   netip.MustParseAddr("fd00::2"),
		InternetV6: netip.MustParseAddr("2001:db8::a"),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(blob) != ipConfigurationSize {
		t.Fatalf("blob is %d bytes, want %d", len(blob), ipConfigurationSize)
	}

	want := []struct {
		at      int
		address string
	}{
		{0, "10.8.1.2"},
		{4, "192.168.1.10"},
		{8, "fd00::2"},
		{24, "2001:db8::a"},
	}
	for _, entry := range want {
		size := 4
		if entry.at >= 8 {
			size = 16
		}
		got, _ := netip.AddrFromSlice(blob[entry.at : entry.at+size])
		if got != netip.MustParseAddr(entry.address) {
			t.Errorf("at %d: %v, want %v", entry.at, got, entry.address)
		}
	}
}

func TestAddressBlobLeavesAbsentIPv6Zero(t *testing.T) {
	blob, err := AddressBlob(Addresses{
		TunnelV4:   netip.MustParseAddr("10.8.1.2"),
		InternetV4: netip.MustParseAddr("192.168.1.10"),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, at := range []int{8, 24} {
		for _, b := range blob[at : at+16] {
			if b != 0 {
				t.Fatalf("the IPv6 half at %d is not zero: %v", at, blob[at:at+16])
			}
		}
	}
}

func TestAddressBlobTakesAnIPv4MappedAddressForNoIPv6(t *testing.T) {
	blob, err := AddressBlob(Addresses{
		TunnelV4:   netip.MustParseAddr("10.8.1.2"),
		InternetV4: netip.MustParseAddr("192.168.1.10"),
		TunnelV6:   netip.MustParseAddr("::ffff:10.8.1.2"),
		InternetV6: netip.MustParseAddr("::ffff:192.168.1.10"),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, at := range []int{8, 24} {
		for _, b := range blob[at : at+16] {
			if b != 0 {
				t.Fatalf("the IPv6 half at %d is not zero: %v", at, blob[at:at+16])
			}
		}
	}
}

func TestAddressBlobRefusesAMissingIPv4(t *testing.T) {
	_, err := AddressBlob(Addresses{TunnelV4: netip.MustParseAddr("10.8.1.2")})
	if !errors.Is(err, ErrNoTunnelAddress) {
		t.Fatalf("got %v, want ErrNoTunnelAddress", err)
	}
}

func TestInvertedSwapsBothPairs(t *testing.T) {
	original := Addresses{
		TunnelV4:   netip.MustParseAddr("10.8.1.2"),
		InternetV4: netip.MustParseAddr("192.168.1.10"),
		TunnelV6:   netip.MustParseAddr("fd00::2"),
		InternetV6: netip.MustParseAddr("2001:db8::a"),
	}
	inverted := original.Inverted()

	if inverted.TunnelV4 != original.InternetV4 || inverted.InternetV4 != original.TunnelV4 {
		t.Errorf("the IPv4 pair was not swapped: %+v", inverted)
	}
	if inverted.TunnelV6 != original.InternetV6 || inverted.InternetV6 != original.TunnelV6 {
		t.Errorf("the IPv6 pair was not swapped: %+v", inverted)
	}
	if inverted.Inverted() != original {
		t.Errorf("inverting twice is not the identity")
	}
}

// ST_QUERY_PROCESS_RESPONSE as the driver fills it: the answer is the header and
// the name, never the whole buffer.
func queryAnswer(split bool, name string) []byte {
	image := utf16Bytes(name)
	answer := make([]byte, 20+len(image))
	binary.LittleEndian.PutUint64(answer[0:], 4242)
	binary.LittleEndian.PutUint64(answer[8:], 4)
	if split {
		answer[16] = 1
	}
	binary.LittleEndian.PutUint16(answer[18:], uint16(len(image)))
	copy(answer[20:], image)
	return answer
}

func TestSplitFromReadsTheFlag(t *testing.T) {
	const name = `\Device\HarddiskVolume3\Program Files (x86)\Steam\steam.exe`
	for _, want := range []bool{true, false} {
		got, err := SplitFrom(queryAnswer(want, name))
		if err != nil || got != want {
			t.Errorf("SplitFrom(split %v) = %v, %v", want, got, err)
		}
	}
}

// Short of the name, the driver answers STATUS_BUFFER_TOO_SMALL for a process it
// tracks, which reads as one it does not.
func TestQueryAnswerSizeHoldsTheLongestName(t *testing.T) {
	if longest := queryAnswerNameAt + 0xFFFE; QueryAnswerSize < longest {
		t.Errorf("QueryAnswerSize = %d, the longest answer is %d", QueryAnswerSize, longest)
	}
}

func TestSplitFromRefusesACutAnswer(t *testing.T) {
	answer := queryAnswer(true, `\Device\HarddiskVolume3\a.exe`)
	for _, size := range []int{0, queryAnswerNameAt - 1, len(answer) - 1} {
		if _, err := SplitFrom(answer[:size]); err == nil {
			t.Errorf("an answer cut to %d bytes should be refused", size)
		}
	}
}

func TestDevicePathReplacesTheDriveLetter(t *testing.T) {
	for _, entry := range []struct{ in, want string }{
		{`C:\Program Files\app.exe`, `\Device\HarddiskVolume3\Program Files\app.exe`},
		{`C:/Program Files/app.exe`, `\Device\HarddiskVolume3\Program Files\app.exe`},
		{`  D:\x\y.exe  `, `\Device\HarddiskVolume4\x\y.exe`},
		{`file:///C:/a.exe`, `\Device\HarddiskVolume3\a.exe`},
	} {
		got, err := DevicePath(entry.in, testDrives)
		if err != nil {
			t.Errorf("DevicePath(%q): %v", entry.in, err)
			continue
		}
		if got != entry.want {
			t.Errorf("DevicePath(%q) = %q, want %q", entry.in, got, entry.want)
		}
	}
}

// The kernel names an image started off a share under the multiple UNC
// provider, whether it was run by UNC or from a mapped letter.
func TestDevicePathPutsAShareUnderTheUNCProvider(t *testing.T) {
	for _, entry := range []struct{ in, want string }{
		{`\\nas\tools\app.exe`, `\Device\Mup\nas\tools\app.exe`},
		{`//nas/tools/bin/app.exe`, `\Device\Mup\nas\tools\bin\app.exe`},
		{`file://nas/tools/app.exe`, `\Device\Mup\nas\tools\app.exe`},
	} {
		got, err := DevicePath(entry.in, testDrives)
		if err != nil {
			t.Errorf("DevicePath(%q): %v", entry.in, err)
			continue
		}
		if got != entry.want {
			t.Errorf("DevicePath(%q) = %q, want %q", entry.in, got, entry.want)
		}
	}
}

func TestDevicePathRefusesWhatIsNotOne(t *testing.T) {
	// An Android package name restored from a phone backup has no drive letter.
	for _, path := range []string{"", "   ", `\\server\share`, `\\?\C:\app.exe`, "org.mozilla.firefox", `C:\`, "C:"} {
		if got, err := DevicePath(path, testDrives); err == nil {
			t.Errorf("DevicePath(%q) = %q, want an error", path, got)
		}
	}
}

func TestDevicePathPassesUpTheResolverFailure(t *testing.T) {
	if _, err := DevicePath(`Z:\a.exe`, testDrives); err == nil {
		t.Fatal("an unmapped drive letter should not resolve")
	}
}

// The kill switch names a shared program without a resolver, and only that one.
func TestSharedDevicePathAnswersOnlyForAShare(t *testing.T) {
	if got, shared := SharedDevicePath(`\\nas\tools\app.exe`); !shared || got != `\Device\Mup\nas\tools\app.exe` {
		t.Errorf("a share = %q, %v", got, shared)
	}
	for _, path := range []string{`C:\a.exe`, `\\nas\tools`} {
		if got, shared := SharedDevicePath(path); shared {
			t.Errorf("SharedDevicePath(%q) = %q, want none", path, got)
		}
	}
}
