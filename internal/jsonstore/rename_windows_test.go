package jsonstore

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A reader that has the document open, as a scanner looking at the last write
// does, holds the replace off only for as long as it keeps the handle.
func TestAWriteWaitsOutAReaderHoldingTheDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.json")
	if err := WriteFile(path, []byte(`["before"]`)); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { reader.Close() })

	if err := WriteFile(path, []byte(`["after"]`)); err != nil {
		t.Fatalf("the write failed behind a reader: %v", err)
	}
	if content, _ := os.ReadFile(path); string(content) != `["after"]` {
		t.Errorf("the document holds %s", content)
	}
}

func TestAWriteBehindAReaderThatStaysGivesUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.json")
	if err := WriteFile(path, []byte(`["before"]`)); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	began := time.Now()
	if err := WriteFile(path, []byte(`["after"]`)); err == nil {
		t.Fatal("the write replaced a document still held open")
	}
	if took := time.Since(began); took > renameFor+time.Second {
		t.Errorf("the write gave up after %v", took)
	}
}
