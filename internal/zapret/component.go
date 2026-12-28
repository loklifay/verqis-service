package zapret

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"verqis-service/internal/logging"
)

var (
	ErrDownload = errors.New("the component did not download")
	ErrDigest   = errors.New("the component is not the release it names")

	// ErrBlocked is an antivirus taking a file away, at writing or later.
	ErrBlocked = errors.New("the component was blocked")

	ErrRunBusy = errors.New("another run holds the run directory")
)

// Source is a release of zapret2 and the files of it this service keeps, each
// pinned by its SHA-256: the archive itself is not signed.
type Source struct {
	Version string
	URL     string

	// MaxSize bounds the download, which is held in memory.
	MaxSize int64
	Files   []File
}

// File is one entry of the archive, kept at Path inside the version directory.
type File struct {
	Entry  string
	Path   string
	SHA256 string
}

// Holding is what the directory holds, without reading the files through.
type Holding string

const (
	HoldingAbsent    Holding = "absent"
	HoldingInstalled Holding = "installed"

	// HoldingBlocked is a version directory with files gone from it, the mark
	// an antivirus leaves.
	HoldingBlocked Holding = "blocked"
)

const (
	partialSuffix = ".partial"

	// previousSuffix marks the release an install moved aside until the new one verifies.
	previousSuffix = ".previous"
)

// Store is the component's directory under the service's hardened data root.
type Store struct {
	Directory string
	Source    Source
	Client    *http.Client

	// Runs is where a Linux run lies, [RunRoot] unless a test says otherwise.
	Runs string

	// slot is held by the one winws2 the run directory belongs to until it ends.
	slot sync.Mutex

	// rename is os.Rename unless a test fails it.
	rename func(from, to string) error
}

// VersionDirectory is where the files of the source live, and a run's working
// directory.
func (s *Store) VersionDirectory() string {
	return filepath.Join(s.Directory, s.Source.Version)
}

// Holding first settles what an install stopped halfway through left.
func (s *Store) Holding() Holding {
	if s.slot.TryLock() {
		if err := s.settleLocked(); err != nil {
			logging.Printf("dpi engine: an unfinished install stays unsettled: %v", err)
		}
		s.slot.Unlock()
	}
	directory := s.VersionDirectory()
	if _, err := os.Stat(directory); err != nil {
		return HoldingAbsent
	}
	for _, file := range s.Source.Files {
		if _, err := os.Stat(filepath.Join(directory, filepath.FromSlash(file.Path))); err != nil {
			return HoldingBlocked
		}
	}
	return HoldingInstalled
}

// Outdated is a version other than the pinned one on disk with the pinned one
// absent: an older service installed it.
func (s *Store) Outdated() bool {
	if s.Holding() != HoldingAbsent {
		return false
	}
	entries, err := os.ReadDir(s.Directory)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != RunDirectory && !strings.HasSuffix(entry.Name(), partialSuffix) {
			return true
		}
	}
	return false
}

// Verify reads every file through, since a run must not start a binary that is
// not the one pinned.
func (s *Store) Verify() error {
	for _, file := range s.Source.Files {
		if err := verifyFile(filepath.Join(s.VersionDirectory(), filepath.FromSlash(file.Path)), file.SHA256); err != nil {
			return err
		}
	}
	return nil
}

// Install downloads the archive into memory, writes the pinned files beside
// their final place, renames them over and reads each back, as an antivirus
// may take a file after the write. The old release stays aside until then.
func (s *Store) Install(ctx context.Context) error {
	archive, err := s.download(ctx)
	if err != nil {
		return err
	}
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDigest, err)
	}
	entries := make(map[string]*zip.File, len(reader.File))
	for _, entry := range reader.File {
		entries[entry.Name] = entry
	}

	if err := os.MkdirAll(s.Directory, 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	staging := s.VersionDirectory() + partialSuffix
	if err := os.RemoveAll(staging); err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	for _, file := range s.Source.Files {
		entry, found := entries[file.Entry]
		if !found {
			return fmt.Errorf("%w: %s is missing", ErrDigest, file.Path)
		}
		content, err := readEntry(entry, s.Source.MaxSize)
		if err != nil {
			return err
		}
		if digest := sha256.Sum256(content); !strings.EqualFold(hex.EncodeToString(digest[:]), file.SHA256) {
			return fmt.Errorf("%w: %s", ErrDigest, file.Path)
		}
		mode := os.FileMode(0o600)
		if file.Path == Executable {
			mode = 0o700
		}
		if err := writeFile(filepath.Join(staging, filepath.FromSlash(file.Path)), content, mode); err != nil {
			return err
		}
	}

	// The swap, not the download: a run holds the files it would rename over.
	if !s.slot.TryLock() {
		return ErrRunBusy
	}
	defer s.slot.Unlock()
	if err := s.settleLocked(); err != nil {
		return blockedOr(ErrDownload, err)
	}
	current := s.VersionDirectory()
	previous := current + previousSuffix
	if err := s.move(current, previous); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return blockedOr(ErrDownload, err)
	}
	if err := s.move(staging, current); err != nil {
		s.putBackLocked()
		return blockedOr(ErrDownload, err)
	}
	if err := s.Verify(); err != nil {
		s.putBackLocked()
		return err
	}
	if err := s.removeVersions(filepath.Base(current)); err != nil {
		logging.Printf("dpi engine: the release replaced stays beside the new one: %v", err)
	}
	return nil
}

func (s *Store) move(from, to string) error {
	if s.rename != nil {
		return s.rename(from, to)
	}
	return os.Rename(from, to)
}

// putBackLocked takes a failed release away for the one it replaced. With
// none replaced, the failed one stays for [Store.Holding] to tell.
func (s *Store) putBackLocked() {
	previous := s.VersionDirectory() + previousSuffix
	if _, err := os.Stat(previous); err != nil {
		return
	}
	if err := os.RemoveAll(s.VersionDirectory()); err != nil {
		logging.Printf("dpi engine: the release that failed to install stays: %v", err)
		return
	}
	if err := s.move(previous, s.VersionDirectory()); err != nil {
		logging.Printf("dpi engine: the release set aside did not come back: %v", err)
	}
}

// settleLocked leaves no release aside: it comes back unless the one in its
// place verifies, which an install stopped after the swap leaves unknown. An
// install must not go on while one stays, or the swap would take it away.
func (s *Store) settleLocked() error {
	current := s.VersionDirectory()
	previous := current + previousSuffix
	if _, err := os.Stat(previous); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := os.Stat(current); err == nil {
		if s.Verify() == nil {
			return os.RemoveAll(previous)
		}
		if err := os.RemoveAll(current); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return s.move(previous, current)
}

// Remove takes every version away. The caller stops the run and the driver
// first, since both hold files open.
func (s *Store) Remove() error {
	if !s.slot.TryLock() {
		return ErrRunBusy
	}
	defer s.slot.Unlock()
	return os.RemoveAll(s.Directory)
}

// removeVersions takes away every version but [kept], and with them what an
// older version's failed install left staged.
func (s *Store) removeVersions(kept ...string) error {
	entries, err := os.ReadDir(s.Directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == RunDirectory || slices.Contains(kept, entry.Name()) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(s.Directory, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) download(ctx context.Context) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Source.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDownload, err)
	}
	response, err := s.Client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDownload, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: answered %d", ErrDownload, response.StatusCode)
	}
	archive, err := io.ReadAll(io.LimitReader(response.Body, s.Source.MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDownload, err)
	}
	if int64(len(archive)) > s.Source.MaxSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrDigest, s.Source.MaxSize)
	}
	return archive, nil
}

func readEntry(entry *zip.File, limit int64) ([]byte, error) {
	opened, err := entry.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDigest, err)
	}
	defer opened.Close()
	content, err := io.ReadAll(io.LimitReader(opened, limit))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDigest, err)
	}
	return content, nil
}

func writeFile(path string, content []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrDownload, err)
	}
	if err := os.WriteFile(path, content, mode); err != nil {
		return blockedOr(ErrDownload, err)
	}
	return nil
}

func verifyFile(path, want string) error {
	file, err := os.Open(path)
	if err != nil {
		return blockedOr(ErrDigest, err)
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return blockedOr(ErrDigest, err)
	}
	if !strings.EqualFold(hex.EncodeToString(digest.Sum(nil)), want) {
		return fmt.Errorf("%w: %s", ErrDigest, filepath.Base(path))
	}
	return nil
}

// blockedOr reads a file that vanished or is refused to the service itself as
// an antivirus at work: nothing else takes files from a directory only SYSTEM
// and administrators may write.
func blockedOr(otherwise error, err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || isVirusError(err) {
		return fmt.Errorf("%w: %v", ErrBlocked, err)
	}
	return fmt.Errorf("%w: %v", otherwise, err)
}
