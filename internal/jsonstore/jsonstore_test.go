package jsonstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"verqis-service/internal/sparsefile"
)

type mode struct {
	Mode string `json:"mode"`
}

func TestSaveReplacesTheDocumentAndLeavesNothingBeside(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "killswitch.json")

	if err := Save(path, mode{Mode: "strict"}); err != nil {
		t.Fatalf("the first write failed: %v", err)
	}
	if err := Save(path, mode{Mode: "soft"}); err != nil {
		t.Fatalf("the second write failed: %v", err)
	}

	if kept := Load[mode](path).Mode; kept != "soft" {
		t.Errorf("mode = %q, want the one written last", kept)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("the directory would not be read: %v", err)
	}
	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Errorf("the directory holds %v, want the document alone", names)
	}
}

func TestSaveMakesTheDirectoryItWritesInto(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "networks.json")

	if err := Save(path, mode{Mode: "strict"}); err != nil {
		t.Fatalf("the write failed: %v", err)
	}
	if kept := Load[mode](path).Mode; kept != "strict" {
		t.Errorf("mode = %q, want what was written", kept)
	}
}

func TestADocumentFarPastAnyThisServiceWritesIsRefusedUnread(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bypass.json")
	sparsefile.Write(t, path, 500<<20, `{"mode":"strict"}`, "\n")

	if _, err := Read[mode](path); !errors.Is(err, ErrMalformed) || Unreadable(err) {
		t.Fatalf("the oversized document read as %v", err)
	}
}

func TestLoadAnswersTheZeroValueForATornDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "killswitch.json")
	if err := os.WriteFile(path, []byte(`{"mode":"str`), 0o600); err != nil {
		t.Fatalf("the torn document would not be written: %v", err)
	}

	if kept := Load[mode](path).Mode; kept != "" {
		t.Errorf("mode = %q, want the zero value", kept)
	}
}
