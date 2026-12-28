package geostore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// tables writes both tables with the core's own types. The real ones are not in the
// repository.
func tables(t *testing.T) (geoip, geosite []byte) {
	t.Helper()

	countries, err := proto.Marshal(&geodata.GeoIPList{
		Entry: []*geodata.GeoIP{{Code: "RU", Cidr: []*geodata.CIDR{
			{Ip: []byte{5, 8, 0, 0}, Prefix: 16},
		}}},
	})
	if err != nil {
		t.Fatalf("marshal geoip: %v", err)
	}
	categories, err := proto.Marshal(&geodata.GeoSiteList{
		Entry: []*geodata.GeoSite{{Code: "CATEGORY-ADS-ALL", Domain: []*geodata.Domain{
			{Type: geodata.Domain_Domain, Value: "example.com"},
		}}},
	})
	if err != nil {
		t.Fatalf("marshal geosite: %v", err)
	}
	return countries, categories
}

func TestInstalledTablesAreReportedByTheirDigest(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)

	if _, ok := Held(directory); ok {
		t.Fatal("an empty directory reported tables")
	}
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}

	held, ok := Held(directory)
	if !ok {
		t.Fatal("the installed tables were not reported")
	}
	if len(held.Geoip) != 64 || held.Geoip == held.Geosite {
		t.Fatalf("digests = %+v, want two SHA-256 of two files", held)
	}

	before := held
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("second install: %v", err)
	}
	if again, _ := Held(directory); again != before {
		t.Fatalf("digests changed on a second install: %+v then %+v", before, again)
	}
}

func TestWhatIsNotATableIsRefusedAndChangesNothing(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}
	before, _ := Held(directory)

	for name, table := range map[string][2][]byte{
		"geoip is not a list":   {[]byte("nonsense"), geosite},
		"geosite is not a list": {geoip, []byte("nonsense")},
	} {
		t.Run(name, func(t *testing.T) {
			err := Install(directory, table[0], table[1])
			if !errors.Is(err, ErrNotTables) {
				t.Fatalf("install = %v, want ErrNotTables", err)
			}
			if after, _ := Held(directory); after != before {
				t.Fatalf("the refused tables replaced what was held: %+v", after)
			}
		})
	}
}

// The application cuts each table to the sets its rules name, so a table with no
// set is what a rule set without categories sends.
func TestATableCutToNothingIsTaken(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)

	for name, table := range map[string][2][]byte{
		"no category": {geoip, nil},
		"no country":  {nil, geosite},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Install(directory, table[0], table[1]); err != nil {
				t.Fatalf("install = %v, want the tables taken", err)
			}
			if _, ok := Held(directory); !ok {
				t.Fatal("the installed tables were not reported")
			}
		})
	}
}

func TestRemovingTablesLeavesNothingAndIsRepeatable(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}

	for range 2 {
		if err := Remove(directory); err != nil {
			t.Fatalf("remove: %v", err)
		}
		if _, ok := Held(directory); ok {
			t.Fatal("tables were still reported after a remove")
		}
	}
	if _, err := os.Stat(directory); !os.IsNotExist(err) {
		t.Fatalf("stat = %v, want the directory gone", err)
	}
}

// Installs and removals from separate connections are whole operations to one
// another: the pair read back is one install's, or nothing.
func TestConcurrentInstallsLeaveOnePairWhole(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)
	otherGeoip := append(append([]byte(nil), geoip...), geoip...)
	otherGeosite := append(append([]byte(nil), geosite...), geosite...)
	pairs := [][2][]byte{{geoip, geosite}, {otherGeoip, otherGeosite}}
	whole := map[Digests]bool{}
	for _, pair := range pairs {
		if err := Install(directory, pair[0], pair[1]); err != nil {
			t.Fatalf("install: %v", err)
		}
		held, _ := Held(directory)
		whole[held] = true
	}

	done := make(chan struct{})
	var writers sync.WaitGroup
	for index, pair := range pairs {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for range 50 {
				_ = Install(directory, pair[0], pair[1])
				if index == 0 {
					_ = Remove(directory)
				}
			}
		}()
	}
	go func() {
		writers.Wait()
		close(done)
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		if held, ok := Held(directory); ok && !whole[held] {
			t.Fatalf("read %+v, a pair no install wrote", held)
		}
	}
}

// otherTables is a second pair, distinct from [tables] in both files.
func otherTables(t *testing.T) (geoip, geosite []byte) {
	t.Helper()
	geoip, geosite = tables(t)
	return append(append([]byte(nil), geoip...), geoip...),
		append(append([]byte(nil), geosite...), geosite...)
}

func installed(t *testing.T, directory string) Digests {
	t.Helper()
	held, ok := Held(directory)
	if !ok {
		t.Fatal("no tables were reported")
	}
	return held
}

func TestATableThatFailsToBeWrittenLeavesThePreviousPair(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}
	before := installed(t, directory)

	written := writeTable
	t.Cleanup(func() { writeTable = written })
	writes := 0
	writeTable = func(path string, content []byte) error {
		writes++
		if writes == 2 {
			return errors.New("the disk is full")
		}
		return written(path, content)
	}
	otherGeoip, otherGeosite := otherTables(t)
	if err := Install(directory, otherGeoip, otherGeosite); err == nil {
		t.Fatal("an install whose second table was not written succeeded")
	}

	if after := installed(t, directory); after != before {
		t.Fatalf("held %+v, want the previous pair %+v", after, before)
	}
}

// A restart finds what an install stopped in the middle of left behind.
func TestAnInstallStoppedHalfwayLeavesOnePairWhole(t *testing.T) {
	otherGeoip, otherGeosite := otherTables(t)
	for name, stop := range map[string]func(t *testing.T, directory string){
		"while writing": func(t *testing.T, directory string) {
			partial := partialOf(directory)
			if err := os.MkdirAll(partial, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(partial, GeoipName), otherGeoip, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"between its renames": func(t *testing.T, directory string) {
			if err := os.Rename(directory, oldOf(directory)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "geo")
			geoip, geosite := tables(t)
			if err := Install(directory, geoip, geosite); err != nil {
				t.Fatalf("install: %v", err)
			}
			before := installed(t, directory)
			stop(t, directory)

			if after := installed(t, directory); after != before {
				t.Fatalf("held %+v, want the previous pair %+v", after, before)
			}
			if err := Install(directory, otherGeoip, otherGeosite); err != nil {
				t.Fatalf("the next install: %v", err)
			}
			if after := installed(t, directory); after == before {
				t.Fatal("the next install did not replace the pair")
			}
			for _, leftover := range []string{partialOf(directory), oldOf(directory)} {
				if _, err := os.Stat(leftover); !os.IsNotExist(err) {
					t.Fatalf("%s: stat = %v, want it gone", leftover, err)
				}
			}
		})
	}
}

// A transient refusal, such as an antivirus holding the directory, must not
// cost the pair an interrupted install set aside.
func TestAnInstallKeepsASetAsidePairItCouldNotRestore(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}
	before := installed(t, directory)
	if err := os.Rename(directory, oldOf(directory)); err != nil {
		t.Fatal(err)
	}

	renamed, written := rename, writeTable
	t.Cleanup(func() { rename, writeTable = renamed, written })
	refused := errors.New("the directory is in use")
	rename = func(from, to string) error {
		if from == oldOf(directory) {
			return refused
		}
		return renamed(from, to)
	}
	writeTable = func(string, []byte) error { return refused }
	otherGeoip, otherGeosite := otherTables(t)
	if err := Install(directory, otherGeoip, otherGeosite); !errors.Is(err, refused) {
		t.Fatalf("install = %v, want the refused restore", err)
	}

	rename, writeTable = renamed, written
	if after := installed(t, directory); after != before {
		t.Fatalf("held %+v, want the set-aside pair %+v", after, before)
	}
}

func TestRemovingDoesNotLeaveAPairToComeBack(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := os.Rename(directory, oldOf(directory)); err != nil {
		t.Fatal(err)
	}

	if err := Remove(directory); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if held, ok := Held(directory); ok {
		t.Fatalf("held %+v after a remove", held)
	}
}

// A core that starts between the renames of an install finds the pair put back, not a missing directory.
func TestAPinPutsBackThePairAnInterruptedInstallSetAside(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := os.Rename(directory, oldOf(directory)); err != nil {
		t.Fatal(err)
	}

	release := pin(directory)
	defer release()

	for name, want := range map[string][]byte{GeoipName: geoip, GeositeName: geosite} {
		got, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s under the pin = %v, %v; want the pair set aside", name, len(got), err)
		}
	}
}

// The XRay core opens the two files one after the other while it starts.
func TestAPinnedPairIsReplacedOnlyOnceReleased(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geo")
	geoip, geosite := tables(t)
	if err := Install(directory, geoip, geosite); err != nil {
		t.Fatalf("install: %v", err)
	}

	otherGeoip, otherGeosite := otherTables(t)
	release := pin(directory)
	done := make(chan error, 1)
	go func() { done <- Install(directory, otherGeoip, otherGeosite) }()
	select {
	case err := <-done:
		release()
		t.Fatalf("an install went through a pin: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	for name, want := range map[string][]byte{GeoipName: geoip, GeositeName: geosite} {
		got, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || !bytes.Equal(got, want) {
			release()
			t.Fatalf("%s under the pin = %v, %v; want the pinned table", name, len(got), err)
		}
	}
	release()

	if err := <-done; err != nil {
		t.Fatalf("install after the release: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(directory, GeositeName))
	if !bytes.Equal(got, otherGeosite) {
		t.Fatal("the install waiting on the pin did not go through")
	}
}
