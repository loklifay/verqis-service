// Package clienttest reads the files the tests of the service share with the client.
package clienttest

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"testing"
)

// Read skips the test without the client checkout beside this repository. A test
// writes [path] whole, as the client's check collects such paths from the sources.
func Read(t testing.TB, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("no client beside this repository: %s", path)
	}
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// Cases reads the JSON document at [path] into [parsed].
func Cases(t testing.TB, path string, parsed any) {
	t.Helper()
	if err := json.Unmarshal(Read(t, path), parsed); err != nil {
		t.Fatalf("unreadable cases in %s: %v", path, err)
	}
}
