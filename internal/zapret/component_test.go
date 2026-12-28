package zapret

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var releaseFiles = map[string][]byte{
	"z/winws2.exe":  []byte("MZ not really winws2"),
	"z/lua/lib.lua": []byte("-- a library"),
}

func archiveOf(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range entries {
		file, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func digestOf(content []byte) string {
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:])
}

func storeServing(t *testing.T, archive []byte, version string) *Store {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(archive)
	}))
	t.Cleanup(server.Close)
	return &Store{
		Directory: filepath.Join(t.TempDir(), "zapret2"),
		Client:    server.Client(),
		Source: Source{
			Version: version,
			URL:     server.URL,
			MaxSize: 1 << 20,
			Files: []File{
				{"z/winws2.exe", "winws2.exe", digestOf(releaseFiles["z/winws2.exe"])},
				{"z/lua/lib.lua", "lua/lib.lua", digestOf(releaseFiles["z/lua/lib.lua"])},
			},
		},
	}
}

func TestTheComponentIsTheFilesItPins(t *testing.T) {
	store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
	if store.Holding() != HoldingAbsent {
		t.Fatalf("a fresh store holds %s", store.Holding())
	}

	if err := store.Install(context.Background()); err != nil {
		t.Fatalf("the component was not installed: %v", err)
	}

	if store.Holding() != HoldingInstalled {
		t.Errorf("the installed store holds %s", store.Holding())
	}
	written, err := os.ReadFile(filepath.Join(store.VersionDirectory(), "lua", "lib.lua"))
	if err != nil || !bytes.Equal(written, releaseFiles["z/lua/lib.lua"]) {
		t.Errorf("the script reads %q, %v", written, err)
	}
	if _, err := os.Stat(store.VersionDirectory() + ".partial"); !errors.Is(err, os.ErrNotExist) {
		t.Error("the staging directory was left behind")
	}
}

func TestAnArchiveWithAnotherFileIsRefusedWhole(t *testing.T) {
	tampered := map[string][]byte{
		"z/winws2.exe":  []byte("MZ something else"),
		"z/lua/lib.lua": releaseFiles["z/lua/lib.lua"],
	}
	store := storeServing(t, archiveOf(t, tampered), "1.0")

	if err := store.Install(context.Background()); !errors.Is(err, ErrDigest) {
		t.Fatalf("a different binary was taken: %v", err)
	}
	if store.Holding() != HoldingAbsent {
		t.Errorf("the refused archive left %s", store.Holding())
	}
}

func TestAnArchiveWithoutAFileIsRefused(t *testing.T) {
	store := storeServing(t, archiveOf(t, map[string][]byte{"z/winws2.exe": releaseFiles["z/winws2.exe"]}), "1.0")

	if err := store.Install(context.Background()); !errors.Is(err, ErrDigest) {
		t.Fatalf("an incomplete archive was taken: %v", err)
	}
}

func TestADownloadLargerThanTheBoundIsNotHeld(t *testing.T) {
	store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
	store.Source.MaxSize = 64

	if err := store.Install(context.Background()); !errors.Is(err, ErrDigest) {
		t.Fatalf("an oversized download was taken: %v", err)
	}
}

func TestAFileTakenAwayReadsAsBlocked(t *testing.T) {
	store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
	if err := store.Install(context.Background()); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(store.VersionDirectory(), "winws2.exe")); err != nil {
		t.Fatal(err)
	}

	if store.Holding() != HoldingBlocked {
		t.Errorf("a store missing its binary holds %s", store.Holding())
	}
	if err := store.Verify(); !errors.Is(err, ErrBlocked) {
		t.Errorf("verifying a missing binary answered %v", err)
	}
}

func TestAFileChangedAfterwardsFailsVerification(t *testing.T) {
	store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
	if err := store.Install(context.Background()); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(store.VersionDirectory(), "winws2.exe"), []byte("MZ patched"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := store.Verify(); !errors.Is(err, ErrDigest) {
		t.Errorf("a changed binary verified: %v", err)
	}
}

func TestANewReleaseReplacesTheOldAndKeepsTheRun(t *testing.T) {
	archive := archiveOf(t, releaseFiles)
	old := storeServing(t, archive, "1.0")
	if err := old.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(old.Directory, RunDirectory)
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}

	next := storeServing(t, archive, "2.0")
	next.Directory = old.Directory
	if err := next.Install(context.Background()); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(old.VersionDirectory()); !errors.Is(err, os.ErrNotExist) {
		t.Error("the old release was kept beside the new one")
	}
	if _, err := os.Stat(run); err != nil {
		t.Errorf("the run directory went with the old release: %v", err)
	}
}

func TestOnlyAnotherInstalledReleaseIsOutdated(t *testing.T) {
	archive := archiveOf(t, releaseFiles)
	old := storeServing(t, archive, "1.0")
	next := storeServing(t, archive, "2.0")
	next.Directory = old.Directory
	if next.Outdated() {
		t.Error("nothing installed reads as outdated")
	}
	if err := os.MkdirAll(filepath.Join(old.Directory, RunDirectory), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(next.VersionDirectory()+partialSuffix, 0o700); err != nil {
		t.Fatal(err)
	}
	if next.Outdated() {
		t.Error("a run directory or a staged install reads as outdated")
	}

	if err := old.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !next.Outdated() {
		t.Error("the older release does not read as outdated")
	}
	if err := next.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if next.Outdated() {
		t.Error("the pinned release reads as outdated")
	}
}

func TestRemovingLeavesNothing(t *testing.T) {
	store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
	if err := store.Install(context.Background()); err != nil {
		t.Fatal(err)
	}

	if err := store.Remove(); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(store.Directory); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory is still there: %v", err)
	}
}

func TestAnOlderReleaseLeftStagedGoesWithIt(t *testing.T) {
	archive := archiveOf(t, releaseFiles)
	old := storeServing(t, archive, "1.0")
	left := old.VersionDirectory() + ".partial"
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}

	next := storeServing(t, archive, "2.0")
	next.Directory = old.Directory
	if err := next.Install(context.Background()); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Error("what the older release left staged was kept")
	}
}

// A session resumed after a failed install runs the release that was in place.
func TestAFailedInstallPutsBackTheReleaseItReplaced(t *testing.T) {
	for _, failure := range []struct {
		name string
		want error
		fail func(t *testing.T, to string) error
	}{
		{"the final rename", ErrDownload, func(*testing.T, string) error { return errors.New("sharing violation") }},
		{"the verification", ErrDigest, func(t *testing.T, to string) error {
			return os.WriteFile(filepath.Join(to, "winws2.exe"), []byte("MZ patched"), 0o600)
		}},
	} {
		t.Run(failure.name, func(t *testing.T) {
			store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
			if err := store.Install(context.Background()); err != nil {
				t.Fatal(err)
			}

			store.rename = func(from, to string) error {
				if !strings.HasSuffix(from, partialSuffix) {
					return os.Rename(from, to)
				}
				if err := os.Rename(from, to); err != nil {
					return err
				}
				return failure.fail(t, to)
			}
			if err := store.Install(context.Background()); !errors.Is(err, failure.want) {
				t.Fatalf("the install answered %v, want %v", err, failure.want)
			}

			if err := store.Verify(); err != nil {
				t.Errorf("the release in place does not verify: %v", err)
			}
			store.rename = nil
			if err := store.Install(context.Background()); err != nil {
				t.Fatalf("the retry failed: %v", err)
			}
			if _, err := os.Stat(store.VersionDirectory() + previousSuffix); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the replaced release stayed aside: %v", err)
			}
		})
	}
}

func TestAReleaseAnInstallLeftAsideComesBack(t *testing.T) {
	store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
	if err := store.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(store.VersionDirectory(), store.VersionDirectory()+previousSuffix); err != nil {
		t.Fatal(err)
	}

	if holding := store.Holding(); holding != HoldingInstalled {
		t.Fatalf("the store holds %s, want the release put back", holding)
	}
	if err := store.Verify(); err != nil {
		t.Error(err)
	}
}

// An install the process stopped halfway through leaves the release it replaced
// aside, and that release must outlive a failed retry.
func TestAReleaseLeftAsideOutlivesAFailingRetry(t *testing.T) {
	corrupt := func(directory string) error {
		return os.WriteFile(filepath.Join(directory, "winws2.exe"), []byte("MZ patched"), 0o600)
	}
	for _, left := range []struct {
		name string
		// published is what the stopped install left in place, if anything.
		published bool
		// stuck fails the way back from aside, once.
		stuck bool
	}{
		{name: "before the swap, with the way back failing once", stuck: true},
		{name: "after the swap, before the verification", published: true},
	} {
		t.Run(left.name, func(t *testing.T) {
			store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
			if err := store.Install(context.Background()); err != nil {
				t.Fatal(err)
			}
			current := store.VersionDirectory()
			if err := os.Rename(current, current+previousSuffix); err != nil {
				t.Fatal(err)
			}
			if left.published {
				if err := os.CopyFS(current, os.DirFS(current+previousSuffix)); err != nil {
					t.Fatal(err)
				}
				if err := corrupt(current); err != nil {
					t.Fatal(err)
				}
			}

			stuck := left.stuck
			store.rename = func(from, to string) error {
				if stuck && strings.HasSuffix(from, previousSuffix) {
					stuck = false
					return errors.New("sharing violation")
				}
				if err := os.Rename(from, to); err != nil {
					return err
				}
				if strings.HasSuffix(from, partialSuffix) {
					return corrupt(to)
				}
				return nil
			}
			if err := store.Install(context.Background()); err == nil {
				t.Fatal("a release that does not verify was installed")
			}

			if holding := store.Holding(); holding != HoldingInstalled {
				t.Fatalf("the store holds %s", holding)
			}
			if err := store.Verify(); err != nil {
				t.Errorf("the release in place does not verify: %v", err)
			}
			if _, err := os.Stat(current + previousSuffix); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a release stayed aside: %v", err)
			}
		})
	}
}

func TestAVerifiedReleaseInPlaceLetsGoOfTheOneAside(t *testing.T) {
	store := storeServing(t, archiveOf(t, releaseFiles), "1.0")
	if err := store.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	aside := store.VersionDirectory() + previousSuffix
	if err := os.MkdirAll(aside, 0o700); err != nil {
		t.Fatal(err)
	}

	if holding := store.Holding(); holding != HoldingInstalled {
		t.Fatalf("the store holds %s", holding)
	}
	if _, err := os.Stat(aside); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the release aside stayed: %v", err)
	}
	if err := store.Verify(); err != nil {
		t.Error(err)
	}
}

func TestAReleaseThatDidNotGoInLeavesTheOlderOneToUpgrade(t *testing.T) {
	archive := archiveOf(t, releaseFiles)
	old := storeServing(t, archive, "1.0")
	if err := old.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	next := storeServing(t, archive, "2.0")
	next.Directory = old.Directory
	next.rename = func(from, to string) error {
		if strings.HasSuffix(from, partialSuffix) {
			return errors.New("sharing violation")
		}
		return os.Rename(from, to)
	}

	if err := next.Install(context.Background()); !errors.Is(err, ErrDownload) {
		t.Fatalf("the install answered %v", err)
	}
	if !next.Outdated() {
		t.Fatal("nothing asks for the release again")
	}
	if err := old.Verify(); err != nil {
		t.Errorf("the older release does not verify: %v", err)
	}

	next.rename = nil
	if err := next.Install(context.Background()); err != nil {
		t.Fatalf("the retry failed: %v", err)
	}
	if _, err := os.Stat(old.VersionDirectory()); !errors.Is(err, os.ErrNotExist) || next.Outdated() {
		t.Errorf("the older release stayed: %v", err)
	}
}
