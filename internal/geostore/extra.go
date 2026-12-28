package geostore

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"

	"verqis-service/internal/dataroot"
	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
)

// The kinds of a subscription provider's table, as its file name spells them.
const (
	KindGeoip   = "geoip"
	KindGeosite = "geosite"
)

// ExtraDirectoryName is a sibling of `geo`, so the core, whose asset location is
// `geo`, reads a provider's table as `ext:../geo-provider/<file>:<code>`.
const ExtraDirectoryName = "geo-provider"

var extraFileName = regexp.MustCompile(`^(geoip|geosite)-([0-9a-f]{64})\.dat$`)

// ExtraTable is one provider's table, named by the SHA-256 of its bytes.
type ExtraTable struct {
	Kind   string
	Digest string
}

func (t ExtraTable) fileName() string { return t.Kind + "-" + t.Digest + ".dat" }

func (t ExtraTable) wellFormed() bool { return extraFileName.MatchString(t.fileName()) }

// ExtraFileName is the file a well-formed table is stored under, or "".
func ExtraFileName(kind, digest string) string {
	table := ExtraTable{Kind: kind, Digest: digest}
	if !table.wellFormed() {
		return ""
	}
	return table.fileName()
}

// ExtraTableOf reads a stored file name back, false for any other name.
func ExtraTableOf(fileName string) (ExtraTable, bool) {
	parts := extraFileName.FindStringSubmatch(fileName)
	if parts == nil {
		return ExtraTable{}, false
	}
	return ExtraTable{Kind: parts[1], Digest: parts[2]}, true
}

// ExtraDirectory is [ExtraDirectoryName] inside the service's data root, beside
// [Directory], whose [Remove] leaves it alone.
func ExtraDirectory() (string, error) {
	root, err := dataroot.Root()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, ExtraDirectoryName), nil
}

// ExtraPath names one provider's table in [ExtraDirectory], or "" for a malformed
// kind or digest or an unknown directory, which readers treat as no table.
func ExtraPath(kind, digest string) string {
	name := ExtraFileName(kind, digest)
	if name == "" {
		return ""
	}
	directory, err := ExtraDirectory()
	if err != nil {
		return ""
	}
	return filepath.Join(directory, name)
}

// InstallExtra stores [table] under the digest of its bytes and answers it.
func InstallExtra(directory, kind string, table Sealed) (string, error) {
	if err := validateKind(kind, table.content); err != nil {
		return "", err
	}
	if err := installNamed(directory, ExtraTable{Kind: kind, Digest: table.digest}.fileName(), table.content); err != nil {
		return "", err
	}
	return table.digest, nil
}

func installNamed(directory, name string, content []byte) error {
	operations.Lock()
	defer operations.Unlock()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("preparing %s: %w", directory, err)
	}
	if err := jsonstore.WriteFile(filepath.Join(directory, name), content); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	return nil
}

// fileVersion tells one write of a file from the next.
type fileVersion struct {
	size     int64
	modified int64
}

// matching remembers, under [operations], the stored files found to hash to
// their name, so a status asked before every start hashes a file once a write.
var matching = map[string]fileVersion{}

// HeldExtra lists the tables in [directory] whose bytes still hash to their
// name. A damaged copy is left out, so the application sends the table again.
func HeldExtra(directory string) []ExtraTable {
	var held []ExtraTable
	for _, name := range heldNamed(directory, extraDigestIn, "a provider table") {
		table, _ := ExtraTableOf(name)
		held = append(held, table)
	}
	return held
}

func extraDigestIn(fileName string) (string, bool) {
	table, ok := ExtraTableOf(fileName)
	return table.Digest, ok
}

// heldNamed lists the files in [directory] whose name [digestIn] reads a digest
// from and whose bytes still hash to it, [what] naming such a file in the log.
func heldNamed(directory string, digestIn func(fileName string) (string, bool), what string) []string {
	operations.Lock()
	defer operations.Unlock()
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil
	}
	var held []string
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		digest, ok := digestIn(entry.Name())
		if !ok {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		seen[path] = true
		if matchesNameLocked(path, digest, entry, what) {
			held = append(held, entry.Name())
		}
	}
	for path := range matching {
		if filepath.Dir(path) == directory && !seen[path] {
			delete(matching, path)
		}
	}
	return held
}

func matchesNameLocked(path, digest string, entry os.DirEntry, what string) bool {
	info, err := entry.Info()
	if err != nil {
		return false
	}
	version := fileVersion{size: info.Size(), modified: info.ModTime().UnixNano()}
	if known, ok := matching[path]; ok && known == version {
		return true
	}
	delete(matching, path)
	actual, err := digestOf(path)
	if err != nil || actual != digest {
		logging.Printf("geo: %s does not match its name and is sent again", what)
		return false
	}
	matching[path] = version
	return true
}

// RetainExtra removes every file in [directory] but the tables of [keep],
// leftovers of an interrupted write included. A missing directory is not an
// error.
func RetainExtra(directory string, keep []ExtraTable) error {
	kept := make(map[string]bool, len(keep))
	for _, table := range keep {
		if table.wellFormed() {
			kept[table.fileName()] = true
		}
	}
	return retainNamed(directory, kept)
}

func retainNamed(directory string, kept map[string]bool) error {
	operations.Lock()
	defer operations.Unlock()
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", directory, err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || kept[entry.Name()] {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("removing %s: %w", entry.Name(), err)
		}
		delete(matching, path)
	}
	return nil
}

// Unlike [Validate], an empty table is refused, as the Android engines read an
// empty file as no table.
func validateKind(kind string, table []byte) error {
	if len(table) == 0 {
		return fmt.Errorf("%w: %s is empty", ErrNotTables, kind)
	}
	var err error
	switch kind {
	case KindGeoip:
		err = proto.Unmarshal(table, &geodata.GeoIPList{})
	case KindGeosite:
		err = proto.Unmarshal(table, &geodata.GeoSiteList{})
	default:
		return fmt.Errorf("%w: no kind %q", ErrNotTables, kind)
	}
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrNotTables, kind, err)
	}
	return nil
}
