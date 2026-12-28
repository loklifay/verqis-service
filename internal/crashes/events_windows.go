package crashes

import (
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"verqis-service/internal/logging"
)

var (
	modadvapi32       = windows.NewLazySystemDLL("advapi32.dll")
	procOpenEventLog  = modadvapi32.NewProc("OpenEventLogW")
	procReadEventLog  = modadvapi32.NewProc("ReadEventLogW")
	procCloseEventLog = modadvapi32.NewProc("CloseEventLog")
)

const (
	eventlogSequentialRead = 0x0001
	eventlogBackwardsRead  = 0x0008

	// Offsets into EVENTLOGRECORD.
	recordTimeGenerated = 12
	recordEventID       = 20
	recordNumStrings    = 26
	recordStringOffset  = 36
	recordSourceName    = 56
)

// ProgramCrashes reads the Application log back to [since], newest first, at
// most [limit].
func ProgramCrashes(since time.Time, limit int) []ProgramCrash {
	source, err := windows.UTF16PtrFromString("Application")
	if err != nil {
		return nil
	}
	handle, _, err := procOpenEventLog.Call(0, uintptr(unsafe.Pointer(source)))
	if handle == 0 {
		logging.Printf("crashes: the Application log did not open: %v", err)
		return nil
	}
	defer procCloseEventLog.Call(handle)

	crashes := []ProgramCrash{}
	buffer := make([]byte, 64*1024)
	for len(crashes) < limit {
		var read, needed uint32
		ok, _, err := procReadEventLog.Call(
			handle,
			eventlogSequentialRead|eventlogBackwardsRead,
			0,
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&read)),
			uintptr(unsafe.Pointer(&needed)),
		)
		if ok == 0 {
			if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) && needed > uint32(len(buffer)) {
				buffer = make([]byte, needed)
				continue
			}
			if !errors.Is(err, windows.ERROR_HANDLE_EOF) {
				logging.Printf("crashes: the Application log was read only in part: %v", err)
			}
			return crashes
		}
		for offset := 0; offset < int(read); {
			length := int(binary.LittleEndian.Uint32(buffer[offset:]))
			if length == 0 || offset+length > int(read) {
				return crashes
			}
			record := buffer[offset : offset+length]
			offset += length
			at := time.Unix(int64(binary.LittleEndian.Uint32(record[recordTimeGenerated:])), 0).UTC()
			if at.Before(since) {
				return crashes
			}
			if crash, ok := crashOf(record, at); ok {
				crashes = append(crashes, crash)
				if len(crashes) == limit {
					return crashes
				}
			}
		}
	}
	return crashes
}

func crashOf(record []byte, at time.Time) (ProgramCrash, bool) {
	id := binary.LittleEndian.Uint32(record[recordEventID:]) & 0xffff
	source, _ := utf16At(record, recordSourceName)
	texts := insertions(record)
	switch {
	// Application Error 1000: app, version, stamp, module, its version and stamp, exception, offset.
	case source == "Application Error" && id == 1000 && len(texts) >= 8 && ours(texts[0]):
		return ProgramCrash{
			At: at, Kind: "crash", Program: texts[0], Version: texts[1],
			Module: texts[3], Exception: texts[6], Offset: texts[7],
		}, true
	// Application Hang 1002: app, version, and on.
	case source == "Application Hang" && id == 1002 && len(texts) >= 2 && ours(texts[0]):
		return ProgramCrash{At: at, Kind: "hang", Program: texts[0], Version: texts[1]}, true
	}
	return ProgramCrash{}, false
}

func ours(program string) bool {
	name := strings.ToLower(program)
	return strings.HasPrefix(name, "verqis") || name == "winws2.exe"
}

func insertions(record []byte) []string {
	count := int(binary.LittleEndian.Uint16(record[recordNumStrings:]))
	offset := int(binary.LittleEndian.Uint32(record[recordStringOffset:]))
	texts := make([]string, 0, count)
	for range count {
		text, next := utf16At(record, offset)
		if next < 0 {
			break
		}
		texts = append(texts, text)
		offset = next
	}
	return texts
}

// utf16At reads a NUL-terminated UTF-16 string at [offset] and answers where the
// next one starts, -1 past the record's end.
func utf16At(record []byte, offset int) (string, int) {
	var units []uint16
	for index := offset; index+1 < len(record); index += 2 {
		unit := binary.LittleEndian.Uint16(record[index:])
		if unit == 0 {
			return windows.UTF16ToString(units), index + 2
		}
		units = append(units, unit)
	}
	return "", -1
}
