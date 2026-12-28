package logging

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAnExpiredLogIsGoneFromItsFile(t *testing.T) {
	logger := ring(t)
	Printf("control line")

	if err := Expire(time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(ringPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(content, []byte("control line")) {
		t.Error("the file still holds the line")
	}
}

func TestAFileOfAnotherLayoutIsNotWiped(t *testing.T) {
	ring(t)
	ringPath = filepath.Join(t.TempDir(), "log.bin")
	if err := os.WriteFile(ringPath, []byte("something else"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Expire(time.Now()); err == nil {
		t.Error("a file of another layout was reported as wiped")
	}
}
