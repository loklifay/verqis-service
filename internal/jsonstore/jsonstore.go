// Package jsonstore keeps small documents beside the service, readable only by
// administrators and the service.
package jsonstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"verqis-service/internal/logging"
)

// Load answers the zero value for a missing, unreadable or torn document.
func Load[T any](path string) T {
	value, err := Read[T](path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		logging.Printf("%v", err)
	}
	return value
}

// ErrMalformed is a document that was read and is not one this service reads:
// reading it again answers the same.
var ErrMalformed = errors.New("not a document this service reads")

// Unreadable is a failure of the read itself, which a later read may get past.
func Unreadable(err error) bool {
	return err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrMalformed)
}

// maxDocument is far past the largest record of routes a country lays, so
// anything longer is no document this service wrote and is never read.
const maxDocument = 64 << 20

// Read is [Load] for a caller that must tell a document never written, which
// wraps [fs.ErrNotExist], from one that could not be read.
func Read[T any](path string) (T, error) {
	var value T
	content, err := readBounded(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrMalformed) {
			return value, err
		}
		return value, fmt.Errorf("%s could not be read: %w", filepath.Base(path), err)
	}
	if err = json.Unmarshal(content, &value); err != nil {
		var empty T
		return empty, fmt.Errorf("%s is %w: %w", filepath.Base(path), ErrMalformed, err)
	}
	return value, nil
}

func readBounded(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxDocument {
		return nil, fmt.Errorf("%s is %w: %d bytes", filepath.Base(path), ErrMalformed, info.Size())
	}
	return io.ReadAll(file)
}

// Save replaces the document atomically: a torn kill switch store would load as
// off.
func Save[T any](path string, value T) error {
	content, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return WriteFile(path, content)
}

// WriteFile replaces path by writing beside it and renaming, so a power loss leaves
// either the old content or the new.
func WriteFile(path string, content []byte) error {
	return WriteFileMode(path, content, 0o600)
}

// WriteFileMode is [WriteFile] for a file others read. The staged name is
// unique, so two writers never share one.
func WriteFileMode(path string, content []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	// Beside the document: a rename across volumes is a copy.
	staged, err := os.CreateTemp(directory, filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := staged.Name()
	defer os.Remove(name)

	if _, err = staged.Write(content); err != nil {
		staged.Close()
		return err
	}
	if err = staged.Sync(); err != nil {
		staged.Close()
		return err
	}
	if err = staged.Close(); err != nil {
		return err
	}
	if err = os.Chmod(name, mode); err != nil {
		return err
	}
	return rename(name, path)
}
