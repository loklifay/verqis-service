package geostore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func TestAProviderTableIsStoredUnderTheDigestOfItsBytes(t *testing.T) {
	directory := filepath.Join(t.TempDir(), ExtraDirectoryName)
	geoip, geosite := tables(t)

	digest, err := InstallExtra(directory, KindGeoip, Seal(geoip))
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	sum := sha256.Sum256(geoip)
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest = %s, want the SHA-256 of the table", digest)
	}
	stored, err := os.ReadFile(filepath.Join(directory, "geoip-"+digest+".dat"))
	if err != nil || !slices.Equal(stored, geoip) {
		t.Fatalf("stored = %d bytes, %v; want the table", len(stored), err)
	}

	other, err := InstallExtra(directory, KindGeosite, Seal(geosite))
	if err != nil {
		t.Fatalf("install the geosite table: %v", err)
	}
	held := HeldExtra(directory)
	want := []ExtraTable{{KindGeoip, digest}, {KindGeosite, other}}
	if !slices.Equal(held, want) {
		t.Fatalf("held = %v, want %v", held, want)
	}
}

// A copy whose bytes no longer hash to its name is not reported, so the
// application hands the table over again instead of a session reading it.
func TestAProviderTableThatNoLongerMatchesItsNameIsNotHeld(t *testing.T) {
	directory := filepath.Join(t.TempDir(), ExtraDirectoryName)
	geoip, _ := tables(t)
	digest, err := InstallExtra(directory, KindGeoip, Seal(geoip))
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if held := HeldExtra(directory); len(held) != 1 {
		t.Fatalf("held = %v, want the installed table", held)
	}

	path := filepath.Join(directory, "geoip-"+digest+".dat")
	if err := os.WriteFile(path, geoip[:len(geoip)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if held := HeldExtra(directory); len(held) != 0 {
		t.Fatalf("a damaged copy was reported as %v", held)
	}

	if _, err := InstallExtra(directory, KindGeoip, Seal(geoip)); err != nil {
		t.Fatalf("install again: %v", err)
	}
	if held := HeldExtra(directory); !slices.Equal(held, []ExtraTable{{KindGeoip, digest}}) {
		t.Fatalf("held = %v once the table went over again", held)
	}
}

func TestWhatIsNotAProviderTableIsRefused(t *testing.T) {
	directory := filepath.Join(t.TempDir(), ExtraDirectoryName)
	geoip, _ := tables(t)

	for name, attempt := range map[string]struct {
		kind  string
		table []byte
	}{
		"an unknown kind": {"geodata", geoip},
		"not a list":      {KindGeoip, []byte("nonsense")},
		"an empty table":  {KindGeoip, nil},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := InstallExtra(directory, attempt.kind, Seal(attempt.table)); !errors.Is(err, ErrNotTables) {
				t.Fatalf("install = %v, want ErrNotTables", err)
			}
			if held := HeldExtra(directory); len(held) != 0 {
				t.Fatalf("a refused table was stored: %v", held)
			}
		})
	}
}

func TestRetainingRemovesEverythingElse(t *testing.T) {
	directory := filepath.Join(t.TempDir(), ExtraDirectoryName)
	geoip, geosite := tables(t)
	kept, err := InstallExtra(directory, KindGeoip, Seal(geoip))
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, err := InstallExtra(directory, KindGeosite, Seal(geosite)); err != nil {
		t.Fatalf("install: %v", err)
	}
	leftover := filepath.Join(directory, "geoip-"+kept+".dat.123456")
	if err := os.WriteFile(leftover, geoip, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RetainExtra(directory, []ExtraTable{{KindGeoip, kept}, {KindGeoip, "../geo"}}); err != nil {
		t.Fatalf("retain: %v", err)
	}
	if held := HeldExtra(directory); !slices.Equal(held, []ExtraTable{{KindGeoip, kept}}) {
		t.Fatalf("held = %v, want the retained table alone", held)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatalf("stat = %v, want the interrupted write gone", err)
	}
	if err := RetainExtra(filepath.Join(t.TempDir(), "absent"), nil); err != nil {
		t.Fatalf("retain over no directory = %v", err)
	}
}

// Each new version of a provider's table is checked once, and the check of the
// one it replaced goes with the file.
func TestTheChecksOfReplacedTablesAreForgotten(t *testing.T) {
	directory := filepath.Join(t.TempDir(), ExtraDirectoryName)
	remembered := func() int {
		count := 0
		for path := range matching {
			if filepath.Dir(path) == directory {
				count++
			}
		}
		return count
	}
	for version := range 5 {
		table, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: fmt.Sprintf("X%d", version)}}})
		if err != nil {
			t.Fatal(err)
		}
		digest, err := InstallExtra(directory, KindGeoip, Seal(table))
		if err != nil {
			t.Fatalf("install: %v", err)
		}
		if err := RetainExtra(directory, []ExtraTable{{KindGeoip, digest}}); err != nil {
			t.Fatalf("retain: %v", err)
		}
		if held := HeldExtra(directory); len(held) != 1 {
			t.Fatalf("held = %v, want the latest table", held)
		}
	}
	if count := remembered(); count != 1 {
		t.Fatalf("%d checks remembered, want the one of the table kept", count)
	}

	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(directory, entries[0].Name())); err != nil {
		t.Fatal(err)
	}
	if held := HeldExtra(directory); len(held) != 0 || remembered() != 0 {
		t.Fatalf("held = %v with %d checks remembered after the file went", held, remembered())
	}
}

// The device's tables go with a removal, a provider's stay until the client
// retains without them.
func TestRemovingTheDeviceTablesLeavesTheProviders(t *testing.T) {
	root := t.TempDir()
	device, extra := filepath.Join(root, "geo"), filepath.Join(root, ExtraDirectoryName)
	geoip, geosite := tables(t)
	if err := Install(device, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, err := InstallExtra(extra, KindGeoip, Seal(geoip)); err != nil {
		t.Fatalf("install: %v", err)
	}

	if err := Remove(device); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if len(HeldExtra(extra)) != 1 {
		t.Fatal("removing the device's tables took a provider's along")
	}
}

func TestOnlyAWellFormedTableHasAName(t *testing.T) {
	digest := hex.EncodeToString(make([]byte, 32))
	for kind, want := range map[[2]string]string{
		{KindGeoip, digest}:             "geoip-" + digest + ".dat",
		{KindGeosite, digest}:           "geosite-" + digest + ".dat",
		{"other", digest}:               "",
		{KindGeoip, digest[:63]}:        "",
		{KindGeoip, "../" + digest[3:]}: "",
		{KindGeoip, "A" + digest[1:]}:   "",
	} {
		if got := ExtraFileName(kind[0], kind[1]); got != want {
			t.Errorf("%s %s = %q, want %q", kind[0], kind[1], got, want)
		}
	}
}

func TestOnlyAWellFormedTableHasAPathInTheProviderDirectory(t *testing.T) {
	directory, err := ExtraDirectory()
	if err != nil {
		t.Skipf("the machine names no data root: %v", err)
	}
	digest := hex.EncodeToString(make([]byte, 32))

	if got, want := ExtraPath(KindGeoip, digest), filepath.Join(directory, "geoip-"+digest+".dat"); got != want {
		t.Errorf("ExtraPath = %q, want %q", got, want)
	}
	if got := ExtraPath("other", digest); got != "" {
		t.Errorf("a table of a kind nobody knows has the path %q", got)
	}
}
