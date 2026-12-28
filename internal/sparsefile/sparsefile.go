// Package sparsefile writes the oversized files tests leave behind for the code
// that must not read them whole, without the disk space their size names.
package sparsefile

import (
	"os"
	"testing"
)

// Write makes [path] [size] bytes long, zeros between [start] and [end].
func Write(t testing.TB, path string, size int64, start, end string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := markSparse(file); err != nil {
		t.Fatalf("%s was not made sparse: %v", path, err)
	}
	if _, err := file.WriteAt([]byte(start), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte(end), size-int64(len(end))); err != nil {
		t.Fatal(err)
	}
}
