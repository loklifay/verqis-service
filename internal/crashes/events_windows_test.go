package crashes

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

// record lays out an EVENTLOGRECORD the way ReadEventLogW hands it over.
func record(source string, id uint32, at time.Time, texts ...string) []byte {
	utf16z := func(text string) []byte {
		units := append(utf16.Encode([]rune(text)), 0)
		bytes := make([]byte, 2*len(units))
		for index, unit := range units {
			binary.LittleEndian.PutUint16(bytes[2*index:], unit)
		}
		return bytes
	}
	body := append(make([]byte, recordSourceName), utf16z(source)...)
	body = append(body, utf16z("MACHINE")...)
	stringOffset := len(body)
	for _, text := range texts {
		body = append(body, utf16z(text)...)
	}
	body = append(body, 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(body[0:], uint32(len(body)))
	binary.LittleEndian.PutUint32(body[recordTimeGenerated:], uint32(at.Unix()))
	binary.LittleEndian.PutUint32(body[recordEventID:], id)
	binary.LittleEndian.PutUint16(body[recordNumStrings:], uint16(len(texts)))
	binary.LittleEndian.PutUint32(body[recordStringOffset:], uint32(stringOffset))
	return body
}

var crashed = time.Date(2026, 12, 11, 22, 4, 0, 0, time.UTC)

func TestAnApplicationErrorOfOursKeepsNoPath(t *testing.T) {
	event := record("Application Error", 1000, crashed,
		"verqis_client.exe", "26.12.801.0", "6750a1b2", "flutter_windows.dll", "3.50.0.0", "6740aa00",
		"c0000005", "00000000002f1a4c", "1f3c", "01db4b2c", `C:\Program Files\Verqis\verqis_client.exe`,
		`C:\Program Files\Verqis\flutter_windows.dll`, "6e5d1a8c-0000-4000-8000-000000000000", "", "")

	crash, ok := crashOf(event, crashed)

	want := ProgramCrash{At: crashed, Kind: "crash", Program: "verqis_client.exe", Version: "26.12.801.0",
		Module: "flutter_windows.dll", Exception: "c0000005", Offset: "00000000002f1a4c"}
	if !ok || crash != want {
		t.Fatalf("the event reads %+v, want %+v", crash, want)
	}
}

func TestAHangOfOursIsKept(t *testing.T) {
	event := record("Application Hang", 1002, crashed,
		"verqis_client.exe", "26.12.801.0", "8076", "01db4b2c", "1342", `C:\Program Files\Verqis\verqis_client.exe`)

	crash, ok := crashOf(event, crashed)

	if !ok || crash.Kind != "hang" || crash.Program != "verqis_client.exe" || crash.Module != "" {
		t.Fatalf("the event reads %+v, found %v", crash, ok)
	}
}

func TestAnotherProgramsCrashIsLeftOut(t *testing.T) {
	event := record("Application Error", 1000, crashed,
		"VSIXAutoUpdate.exe", "18.13", "fc15b549", "KERNELBASE.dll", "10.0", "81d3b66c", "e0434352", "0016d6b4")

	if crash, ok := crashOf(event, crashed); ok {
		t.Fatalf("a crash of another program reads %+v", crash)
	}
}

func TestTheApplicationLogIsReadWithoutFailing(t *testing.T) {
	for _, crash := range ProgramCrashes(time.Now().Add(-30*24*time.Hour), 5) {
		if !ours(crash.Program) {
			t.Fatalf("the log gave %+v", crash)
		}
	}
}
