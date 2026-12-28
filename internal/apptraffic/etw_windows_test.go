package apptraffic

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"
)

// The layouts are the 64-bit ones, the service ships for amd64 and arm64.
func TestStructuresMatchTheWindowsLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("the layouts below are 64-bit")
	}
	var logfile eventTraceLogfile
	var record eventRecord
	cases := []struct {
		name      string
		got, want uintptr
	}{
		{"EVENT_TRACE_PROPERTIES", unsafe.Sizeof(eventTraceProperties{}), 120},
		{"EVENT_HEADER", unsafe.Sizeof(eventHeader{}), 80},
		{"EVENT_RECORD", unsafe.Sizeof(record), 112},
		{"EVENT_RECORD.UserData", unsafe.Offsetof(record.UserData), 96},
		{"EVENT_TRACE", unsafe.Sizeof(eventTrace{}), 88},
		{"TRACE_LOGFILE_HEADER", unsafe.Sizeof(traceLogfileHeader{}), 280},
		{"EVENT_TRACE_LOGFILEW", unsafe.Sizeof(logfile), 448},
		{"EVENT_TRACE_LOGFILEW.EventRecordCallback", unsafe.Offsetof(logfile.EventRecordCallback), 424},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", c.name, c.got, c.want)
		}
	}
}

// networkEvent is laid out as the templates Get-WinEvent -ListProvider gives for
// Microsoft-Windows-Kernel-Network on Windows 11 26300.
func networkEvent(process, bytes uint32, destination, source netip.AddrPort) []byte {
	data := binary.LittleEndian.AppendUint32(nil, process)
	data = binary.LittleEndian.AppendUint32(data, bytes)
	data = append(data, destination.Addr().AsSlice()...)
	data = append(data, source.Addr().AsSlice()...)
	data = binary.BigEndian.AppendUint16(data, destination.Port())
	data = binary.BigEndian.AppendUint16(data, source.Port())
	return append(data, make([]byte, 8)...)
}

func TestSendAndReceiveEventsAreRead(t *testing.T) {
	far4, near4 := netip.MustParseAddrPort("203.0.113.7:443"), netip.MustParseAddrPort("192.168.0.5:50123")
	far6, near6 := netip.MustParseAddrPort("[2001:db8::7]:443"), netip.MustParseAddrPort("[2001:db8::5]:50123")
	for _, c := range []struct {
		id        uint16
		sent      bool
		far, near netip.AddrPort
	}{
		{10, true, far4, near4}, {11, false, far4, near4}, {26, true, far6, near6}, {27, false, far6, near6},
		{42, true, far4, near4}, {43, false, far4, near4}, {58, true, far6, near6}, {59, false, far6, near6},
	} {
		want := movement{process: 0x1234, datagram: c.id >= 42, moved: Usage{Received: 1500}, one: c.far, other: c.near}
		if c.sent {
			want.moved = Usage{Sent: 1500}
		}
		read, ok := parseRecord(c.id, 0, networkEvent(0x1234, 1500, c.far, c.near))
		if !ok || read != want {
			t.Errorf("event %d: %+v, ok %v, want %+v", c.id, read, ok, want)
		}
	}
}

func TestOtherEventsAndVersionsAreSkipped(t *testing.T) {
	data := networkEvent(1, 2, netip.MustParseAddrPort("203.0.113.7:443"), netip.MustParseAddrPort("192.168.0.5:50123"))
	if _, ok := parseRecord(12, 0, data); ok {
		t.Error("a connect event was read as bytes")
	}
	if _, ok := parseRecord(10, 1, data); ok {
		t.Error("a version the layout was not read from was trusted")
	}
	if _, ok := parseRecord(10, 0, data[:19]); ok {
		t.Error("a short payload was read")
	}
	if _, ok := parseRecord(26, 0, data); ok {
		t.Error("a payload too short for IPv6 addresses was read")
	}
}

func TestLoopbackIsLeftOutUnlessItGoesThroughThisProcess(t *testing.T) {
	const proxy, resolver = 1080, 5353
	ports := &entrances{
		read: func() (map[entrance]struct{}, error) {
			return map[entrance]struct{}{{port: proxy}: {}, {datagram: true, port: resolver}: {}}, nil
		},
		now:  time.Now,
		seen: map[entrance]time.Time{},
	}
	trace := &traceSink{entrances: ports}
	for _, c := range []struct {
		one, other string
		datagram   bool
		leaves     bool
	}{
		{"203.0.113.7:443", "192.168.0.5:50123", false, true},
		{"192.168.0.1:445", "192.168.0.5:50123", false, true},
		{"127.0.0.1:28194", "127.0.0.1:28194", false, false},
		{"[::1]:28194", "[::1]:50123", false, false},
		{"192.168.0.5:8080", "192.168.0.5:50123", false, false},
		{"127.0.0.1:1080", "127.0.0.1:50123", false, true},
		{"127.0.0.1:50123", "127.0.0.1:1080", false, true},
		{"127.0.0.1:50123", "127.0.0.1:1080", true, false},
		{"127.0.0.1:50123", "127.0.0.1:5353", true, true},
		{"127.0.0.1:50123", "127.0.0.1:5353", false, false},
	} {
		read := movement{datagram: c.datagram, one: netip.MustParseAddrPort(c.one), other: netip.MustParseAddrPort(c.other)}
		if got := trace.leaves(read); got != c.leaves {
			t.Errorf("%s and %s: leaves %v, want %v", c.one, c.other, got, c.leaves)
		}
	}
}

func utf16Bytes(text string) []byte {
	var data []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		data = binary.LittleEndian.AppendUint16(data, unit)
	}
	return append(data, 0, 0)
}

// Laid out as the templates Get-WinEvent -ListProvider gives for
// Microsoft-Windows-Kernel-Process on Windows 11 26300.
func TestProcessStartsOfEveryKnownVersionAreRead(t *testing.T) {
	const image = `\Device\HarddiskVolume3\Apps\short.exe`
	const created = int64(134_000_000_000_000_000)
	early := binary.LittleEndian.AppendUint32(nil, 0x1234)
	early = binary.LittleEndian.AppendUint64(early, uint64(created))
	early = append(early, make([]byte, 8)...)
	flagged := append(append([]byte{}, early...), make([]byte, 4)...)

	late := binary.LittleEndian.AppendUint32(nil, 0x1234)
	late = binary.LittleEndian.AppendUint64(late, 77)
	late = binary.LittleEndian.AppendUint64(late, uint64(created))
	late = append(late, make([]byte, 28)...)
	// S-1-16-12288, the high mandatory level: one sub-authority.
	late = append(late, 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x30, 0, 0)

	for _, c := range []struct {
		version uint8
		head    []byte
	}{{0, early}, {1, flagged}, {2, flagged}, {3, late}, {4, late}} {
		data := append(append([]byte{}, c.head...), utf16Bytes(image)...)
		data = append(data, make([]byte, 16)...)
		id, started, path, ok := parseStart(c.version, data)
		if !ok || id != 0x1234 || started != created || path != image {
			t.Errorf("version %d: id %#x, started %d, path %q, ok %v", c.version, id, started, path, ok)
		}
	}
	if _, _, _, ok := parseStart(5, append(late, utf16Bytes(image)...)); ok {
		t.Error("a version the layout was not read from was trusted")
	}
	if _, _, _, ok := parseStart(0, early[:10]); ok {
		t.Error("a short payload was read")
	}
	if _, _, _, ok := parseStart(0, early); ok {
		t.Error("an image without its terminating zero was read")
	}
}

func TestProcessStopsOfEveryKnownVersionAreRead(t *testing.T) {
	early := binary.LittleEndian.AppendUint32(nil, 0x1234)
	early = binary.LittleEndian.AppendUint64(early, 100)
	early = binary.LittleEndian.AppendUint64(early, 200)
	late := binary.LittleEndian.AppendUint32(nil, 0x1234)
	late = binary.LittleEndian.AppendUint64(late, 77)
	late = binary.LittleEndian.AppendUint64(late, 100)
	late = binary.LittleEndian.AppendUint64(late, 200)

	for _, c := range []struct {
		version uint8
		data    []byte
	}{{0, early}, {1, early}, {2, late}} {
		id, started, exited, ok := parseStop(c.version, append(c.data, make([]byte, 40)...))
		if !ok || id != 0x1234 || started != 100 || exited != 200 {
			t.Errorf("version %d: id %#x, started %d, exited %d, ok %v", c.version, id, started, exited, ok)
		}
	}
	if _, _, _, ok := parseStop(3, late); ok {
		t.Error("a version the layout was not read from was trusted")
	}
	if _, _, _, ok := parseStop(2, late[:20]); ok {
		t.Error("a short payload was read")
	}
}

func TestDevicePathsAreReadAsTheDrivesAnOpenProcessAnswers(t *testing.T) {
	devices := map[string]string{`\Device\HarddiskVolume3`: "C:", `\Device\HarddiskVolume12`: "D:"}
	for _, c := range []struct {
		native, want string
		ok           bool
	}{
		{`\Device\HarddiskVolume3\Apps\short.exe`, `C:\Apps\short.exe`, true},
		{`\device\harddiskvolume12\Tools\x.exe`, `D:\Tools\x.exe`, true},
		{`\Device\HarddiskVolume1\Apps\short.exe`, "", false},
		{`\Device\Mup\server\share\app.exe`, `\\server\share\app.exe`, true},
		{`C:\Apps\short.exe`, "", false},
	} {
		got, ok := drivePath(devices, c.native)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: %q, %v, want %q, %v", c.native, got, ok, c.want, c.ok)
		}
	}
}
