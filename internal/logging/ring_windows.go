package logging

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/ringlogger"
)

// Init points the standard logger at the ring buffer shared with the tunnel
// process. The tunnel child calls it before amneziawg-windows logs, whose
// InitGlobalLogger then leaves the redacting destination in place.
func Init(tag string) error {
	if err := ringlogger.InitGlobalLogger(tag); err != nil {
		return err
	}
	log.SetOutput(redacting{ringlogger.Global})
	root, err := conf.RootDirectory(true)
	if err != nil {
		return err
	}
	ringPath = filepath.Join(root, "log.bin")
	return nil
}

// floor is the last line [LinesAfter] leaves out, nil for none: the ring is also
// mapped by the tunnel process, so [Clear] moves the floor instead of emptying it.
var floor atomic.Pointer[keptFloor]

// LinesAfter is what is above [floor] and written past [moment], redacted and
// stamped in UTC.
func LinesAfter(moment time.Time) []string {
	if ringlogger.Global == nil {
		return nil
	}
	followed, _ := above(ringlogger.Global, floor.Load())
	lines := make([]string, 0, len(followed))
	for _, entry := range followed {
		if !entry.Stamp.After(moment) {
			continue
		}
		lines = append(lines, entry.Stamp.UTC().Format(lineStamp)+" "+Redact(entry.Line))
	}
	return lines
}

func clearRing() error {
	if ringlogger.Global == nil {
		return nil
	}
	followed, next := above(ringlogger.Global, floor.Load())
	if len(followed) == 0 {
		return nil
	}
	last := followed[len(followed)-1]
	kept := keptFloor{Cursor: next, Stamp: last.Stamp.UnixNano(), line: last.Line}
	floor.Store(&kept)
	return keepFloor(kept)
}

// above reads the lines after [kept] and the cursor past the last of them.
// The cursor alone cannot tell no new lines from a whole ring of them, so
// [kept] counts only while it still sits before the cursor. Past that the whole ring is new.
func above(ring *ringlogger.Ringlogger, kept *keptFloor) ([]ringlogger.FollowLine, uint32) {
	if kept != nil {
		followed, next := ring.FollowFromCursor((kept.Cursor + ringLines - 1) % ringLines)
		if len(followed) > 0 && kept.is(followed[0]) {
			return followed[1:], next
		}
	}
	followed, next := ring.FollowFromCursor(ringlogger.CursorAll)
	if kept != nil && len(followed) > 0 && kept.is(followed[0]) {
		return followed[1:], next
	}
	return followed, next
}

// ringLines is ringlogger's maxLines, the period of its cursor.
const ringLines = 2048

const floorFile = "log-floor.json"

// floorPath is where the floor outlives the process, as the ring file does.
var floorPath atomic.Pointer[string]

// keptFloor names the last line cleared beside the cursor past it: the cursor
// means the same place only while that line still sits before it.
type keptFloor struct {
	Cursor uint32 `json:"cursor"`
	Stamp  int64  `json:"stamp"`
	// line tells apart lines of one clock tick, not written down because the ring holds them unredacted.
	line string
}

func (k *keptFloor) is(line ringlogger.FollowLine) bool {
	return line.Stamp.UnixNano() == k.Stamp && (k.line == "" || line.Line == k.line)
}

// KeepFloor keeps what [Clear] hid in [directory] and hides again what an
// earlier run cleared. [LinesAfter] shows it all once the ring wrote over it.
func KeepFloor(directory string) {
	path := filepath.Join(directory, floorFile)
	floorPath.Store(&path)
	content, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			Printf("the log cleared before the restart could not be read: %v", err)
		}
		return
	}
	var kept keptFloor
	if err := json.Unmarshal(content, &kept); err != nil || kept.Cursor >= ringLines {
		Printf("the log cleared before the restart is not a floor this service reads: %v", err)
		return
	}
	floor.CompareAndSwap(nil, &kept)
}

func keepFloor(kept keptFloor) error {
	path := floorPath.Load()
	if path == nil {
		return nil
	}
	content, err := json.Marshal(kept)
	if err == nil {
		err = replaceFile(*path, content)
	}
	if err != nil {
		return fmt.Errorf("the cleared log comes back after a restart: %w", err)
	}
	return nil
}

func replaceFile(path string, content []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, writeErr := temporary.Write(content)
	closeErr := temporary.Close()
	if err = errors.Join(writeErr, closeErr); err == nil {
		err = os.Rename(temporary.Name(), path)
	}
	if err != nil {
		_ = os.Remove(temporary.Name())
	}
	return err
}
