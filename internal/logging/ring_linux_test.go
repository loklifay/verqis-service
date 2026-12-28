package logging

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// ring gives one test an empty buffer in place of whatever the process holds.
func ring(t *testing.T) *memoryRing {
	t.Helper()
	_ = clearRing()
	if err := Init("TST"); err != nil {
		t.Fatalf("no ring log: %v", err)
	}
	t.Cleanup(func() {
		log.SetOutput(redacting{os.Stderr})
		_ = clearRing()
	})
	return &memory
}

func stored(t *testing.T, logger *memoryRing) []string {
	t.Helper()
	logger.mutex.Lock()
	defer logger.mutex.Unlock()
	lines := make([]string, 0, len(logger.entries))
	for _, kept := range logger.entries {
		lines = append(lines, kept.line)
	}
	return lines
}

func TestTheRingKeepsTheNewestLinesInOrder(t *testing.T) {
	ring(t)

	for index := range ringLines + 3 {
		Printf("line %d", index)
	}

	lines := Lines()
	if len(lines) != ringLines {
		t.Fatalf("kept %d lines, want %d", len(lines), ringLines)
	}
	if !strings.HasSuffix(lines[0], "line 3") {
		t.Errorf("the oldest kept line is %q, want line 3", lines[0])
	}
	if want := fmt.Sprintf("line %d", ringLines+2); !strings.HasSuffix(lines[len(lines)-1], want) {
		t.Errorf("the newest line is %q, want %q", lines[len(lines)-1], want)
	}
}

func TestALongLineIsCutInMemoryAloneAndBetweenCharacters(t *testing.T) {
	logger := ring(t)
	var journal bytes.Buffer
	log.SetOutput(redacting{io.MultiWriter(logger, &journal)})
	long := "x" + strings.Repeat("ж", ringLineBytes)

	Printf("short")
	Printf("%s", long)
	Printf("%s", strings.Repeat("y", ringLineBytes))

	lines := stored(t, logger)
	cut := fmt.Sprintf("TST: %s... (%d bytes cut)", long[:ringLineBytes-1], len(long)-ringLineBytes+1)
	if want := []string{"TST: short", cut, "TST: " + strings.Repeat("y", ringLineBytes)}; !slices.Equal(lines, want) {
		t.Errorf("kept %q", lines)
	}
	if !utf8.ValidString(lines[1]) {
		t.Error("the cut went through a character")
	}
	if !strings.Contains(journal.String(), long+"\n") {
		t.Error("the journal was not handed the whole line")
	}
}
