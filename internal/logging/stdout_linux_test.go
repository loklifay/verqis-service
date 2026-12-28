package logging

import (
	"os"
	"path/filepath"
	"testing"

	"verqis-service/internal/sparsefile"
)

func TestALogAnOlderBuildLeftUnderStdoutKeepsItsNewestLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	sparsefile.Write(t, path, 500<<20, "", "\nthe newest line\n")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	if err := trimAppended(file, stdoutLimit, stdoutKept); err != nil {
		t.Fatalf("the log was not trimmed: %v", err)
	}
	if _, err := file.WriteString("the next line\n"); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(path)
	if err != nil || string(content) != "the newest line\nthe next line\n" {
		t.Fatalf("the log holds %d bytes: %v", len(content), err)
	}
}

func TestAFileNotOpenedToAppendIsLeftAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	sparsefile.Write(t, path, 500<<20, "", "\nthe newest line\n")
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	if err := trimAppended(file, stdoutLimit, stdoutKept); err != nil {
		t.Fatal(err)
	}

	if info, err := os.Stat(path); err != nil || info.Size() != 500<<20 {
		t.Fatalf("the file was cut: %v", err)
	}
}
