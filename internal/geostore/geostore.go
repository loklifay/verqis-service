// Package geostore keeps the geo tables and rule lists the application
// downloads where the LocalSystem engines read them, so no privileged process
// opens a caller-chosen path.
package geostore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
)

// The file names xray-core resolves `geoip:` and `geosite:` to.
const (
	GeoipName   = "geoip.dat"
	GeositeName = "geosite.dat"
)

// ErrNotTables guards the pipe. The client validates the tables before sending
// them.
var ErrNotTables = errors.New("the geo tables are not readable")

// Digests are the SHA-256 of the stored files, which the application compares with
// its copy.
type Digests struct {
	Geoip   string
	Geosite string
}

// operations keeps every install, removal and reading of the pair whole
// against the others: callers come from separate connections, and a removal
// between an install's two renames would leave half of it.
var operations sync.Mutex

// writeTable and rename are variables so a test can fail one write or rename.
var (
	writeTable = jsonstore.WriteFile
	rename     = os.Rename
)

// Pin holds what [Directory] publishes until release: an install or removal
// waits, so a reader opening the tables one by one gets them from one pair.
func Pin() (release func()) {
	directory, err := Directory()
	if err != nil {
		directory = ""
	}
	return pin(directory)
}

func pin(directory string) func() {
	operations.Lock()
	if directory != "" {
		logUnrestored(restoreInterrupted(directory))
	}
	return operations.Unlock
}

// Held answers what is in [directory], and false when no tables are.
func Held(directory string) (Digests, bool) {
	operations.Lock()
	defer operations.Unlock()
	logUnrestored(restoreInterrupted(directory))
	geoip, err := digestOf(filepath.Join(directory, GeoipName))
	if err != nil {
		return Digests{}, false
	}
	geosite, err := digestOf(filepath.Join(directory, GeositeName))
	if err != nil {
		return Digests{}, false
	}
	return Digests{Geoip: geoip, Geosite: geosite}, true
}

// Install prepares both tables in a directory of their own and swaps it for
// [directory], so a failed write publishes nothing and the pair is never mixed.
func Install(directory string, geoip, geosite []byte) error {
	if err := Validate(geoip, geosite); err != nil {
		return err
	}
	operations.Lock()
	defer operations.Unlock()
	// Clearing below would delete the set-aside pair, the only whole one.
	if err := restoreInterrupted(directory); err != nil {
		return err
	}
	partial, old := partialOf(directory), oldOf(directory)
	for _, leftover := range []string{partial, old} {
		if err := os.RemoveAll(leftover); err != nil {
			return fmt.Errorf("clearing %s: %w", leftover, err)
		}
	}
	if err := os.MkdirAll(partial, 0o700); err != nil {
		return fmt.Errorf("preparing %s: %w", partial, err)
	}
	for _, table := range []struct {
		name  string
		bytes []byte
	}{{GeoipName, geoip}, {GeositeName, geosite}} {
		if err := writeTable(filepath.Join(partial, table.name), table.bytes); err != nil {
			_ = os.RemoveAll(partial)
			return fmt.Errorf("writing %s: %w", table.name, err)
		}
	}

	held := true
	if err := rename(directory, old); errors.Is(err, fs.ErrNotExist) {
		held = false
	} else if err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("setting %s aside: %w", directory, err)
	}
	if err := rename(partial, directory); err != nil {
		err = fmt.Errorf("publishing %s: %w", directory, err)
		if held {
			err = errors.Join(err, restoreInterrupted(directory))
		}
		_ = os.RemoveAll(partial)
		return err
	}
	if err := os.RemoveAll(old); err != nil {
		logging.Printf("geo: the previous tables were left behind: %v", err)
	}
	return nil
}

// Remove deletes the tables. A missing directory is not an error. The set-aside
// pair goes first, or [restoreInterrupted] would bring it back.
func Remove(directory string) error {
	operations.Lock()
	defer operations.Unlock()
	for _, path := range []string{oldOf(directory), partialOf(directory), directory} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("removing %s: %w", path, err)
		}
	}
	return nil
}

func partialOf(directory string) string { return directory + ".partial" }

func oldOf(directory string) string { return directory + ".old" }

// restoreInterrupted puts back the pair an install set aside and stopped
// before publishing the next: it is the only whole one, so a failure leaves it
// set aside for the next call. Called under [operations].
func restoreInterrupted(directory string) error {
	if _, err := os.Stat(directory); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	switch err := rename(oldOf(directory), directory); {
	case err == nil:
		logging.Printf("geo: the tables were restored after an interrupted install")
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("restoring the tables of an interrupted install: %w", err)
	}
	return nil
}

func logUnrestored(err error) {
	if err != nil {
		logging.Printf("geo: %v", err)
	}
}

// Validate parses both tables with the core's own reader. Which sets are needed is
// the application's check. An empty table is one cut to no rule's sets.
func Validate(geoip, geosite []byte) error {
	var countries geodata.GeoIPList
	if err := proto.Unmarshal(geoip, &countries); err != nil {
		return fmt.Errorf("%w: geoip: %v", ErrNotTables, err)
	}
	var categories geodata.GeoSiteList
	if err := proto.Unmarshal(geosite, &categories); err != nil {
		return fmt.Errorf("%w: geosite: %v", ErrNotTables, err)
	}
	return nil
}

func digestOf(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
