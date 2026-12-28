package logging

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-windows/v3/ringlogger"
	"golang.org/x/sys/windows"
)

// ringPath is the file behind [ringlogger.Global], set by [Init].
var ringPath string

const ringMagic = 0xbadbabe

// ringImage is ringlogger's own layout of the file, which it does not export.
type ringImage struct {
	magic uint32
	_     uint32
	lines [ringLines]struct {
		stamp int64
		text  [512]byte
	}
}

var errRingLayout = errors.New("the log ring is not laid out as this service reads it")

// wipeRing blanks the lines of both processes through a mapping of its own. The
// stamps stay, as a reader stops at a line without one. A line written into a
// slot at the very moment it is blanked may come out cut.
func wipeRing(until time.Time) (wiped int, err error) {
	if ringlogger.Global == nil {
		return 0, nil
	}
	file, err := os.OpenFile(ringPath, os.O_RDWR, 0)
	if err != nil {
		return 0, fmt.Errorf("the log ring did not open: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	const size = unsafe.Sizeof(ringImage{})
	if info.Size() != int64(size) {
		return 0, errRingLayout
	}
	mapping, err := windows.CreateFileMapping(windows.Handle(file.Fd()), nil, windows.PAGE_READWRITE, 0, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("the log ring did not map: %w", err)
	}
	defer windows.CloseHandle(mapping)
	view, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_WRITE, 0, 0, size)
	if err != nil {
		return 0, fmt.Errorf("the log ring did not map: %w", err)
	}
	defer windows.UnmapViewOfFile(view)
	// Through its address: vet takes a plain conversion of a uintptr for a stale one.
	ring := *(**ringImage)(unsafe.Pointer(&view))
	if ring.magic != ringMagic {
		return 0, errRingLayout
	}
	for index := range ring.lines {
		line := &ring.lines[index]
		stamp := atomic.LoadInt64(&line.stamp)
		if stamp == 0 || stamp > until.UnixNano() || line.text[0] == 0 {
			continue
		}
		clear(line.text[:])
		wiped++
	}
	if wiped == 0 {
		return 0, nil
	}
	// The pages reach the disk by themselves, only a power loss could bring the lines back.
	if err := windows.FlushViewOfFile(view, size); err != nil {
		return wiped, fmt.Errorf("the wiped log ring was not flushed: %w", err)
	}
	return wiped, nil
}
