package logging

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"
	"unicode/utf8"
)

// ringLines matches the Windows ring: what the client shows is the same length
// on both.
const ringLines = 2048

// ringLineBytes bounds the text of one line kept in memory, the journal takes it whole.
const ringLineBytes = 2048

// Init keeps every line in memory for [LinesAfter] and passes it on to stderr, which
// systemd hands to the journal. The tunnel runs inside this process, so there is
// no second writer to share a file with.
func Init(tag string) error {
	memory.tag = tag
	log.SetFlags(0)
	log.SetOutput(redacting{io.MultiWriter(&memory, os.Stderr)})
	return nil
}

type entry struct {
	stamp time.Time
	line  string
}

type memoryRing struct {
	mutex   sync.Mutex
	tag     string
	entries []entry
	next    int
}

var memory memoryRing

func (r *memoryRing) Write(text []byte) (int, error) {
	line := r.tag + ": " + shortened(bytes.TrimRight(text, "\n"))
	r.mutex.Lock()
	defer r.mutex.Unlock()
	written := entry{stamp: time.Now(), line: line}
	if len(r.entries) < ringLines {
		r.entries = append(r.entries, written)
	} else {
		r.entries[r.next] = written
	}
	r.next = (r.next + 1) % ringLines
	return len(text), nil
}

// shortened cuts [text] to [ringLineBytes] between two characters and says how much went.
func shortened(text []byte) string {
	if len(text) <= ringLineBytes {
		return string(text)
	}
	cut := ringLineBytes
	for cut > ringLineBytes-utf8.UTFMax && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... (%d bytes cut)", text[:cut], len(text)-cut)
}

// LinesAfter is what is kept and written past [moment], oldest first, stamped in
// UTC. [Init] redacted each line on the way in.
func LinesAfter(moment time.Time) []string {
	memory.mutex.Lock()
	defer memory.mutex.Unlock()
	followed := memory.after(moment)
	lines := make([]string, 0, len(followed))
	for _, kept := range followed {
		lines = append(lines, kept.stamp.UTC().Format(lineStamp)+" "+kept.line)
	}
	return lines
}

// after is a copy of the entries past [moment], oldest first, under the lock.
func (r *memoryRing) after(moment time.Time) []entry {
	start := 0
	if len(r.entries) == ringLines {
		start = r.next
	}
	followed := make([]entry, 0, len(r.entries))
	for index := range r.entries {
		if kept := r.entries[(start+index)%len(r.entries)]; kept.stamp.After(moment) {
			followed = append(followed, kept)
		}
	}
	return followed
}

// wipeRing leaves the journal alone: what systemd keeps is the system's.
func wipeRing(until time.Time) (wiped int, err error) {
	memory.mutex.Lock()
	defer memory.mutex.Unlock()
	left := memory.after(until)
	wiped = len(memory.entries) - len(left)
	memory.entries = left
	memory.next = len(left) % ringLines
	return wiped, nil
}

func clearRing() error {
	memory.mutex.Lock()
	defer memory.mutex.Unlock()
	memory.entries = nil
	memory.next = 0
	return nil
}
