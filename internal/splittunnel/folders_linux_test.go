package splittunnel

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestAFolderCountsItsExecutablesInSubfolders(t *testing.T) {
	folder := t.TempDir()
	for name, mode := range map[string]os.FileMode{
		"app":               0o755,
		"lib/helper":        0o700,
		"lib/libthing.so.1": 0o644,
		"share/readme":      0o644,
		"bin/deeper/run.sh": 0o755,
	} {
		path := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, mode); err != nil {
			t.Fatal(err)
		}
	}

	if got := countPrograms(folder); got != 3 {
		t.Errorf("counted %d programs, want the three executables", got)
	}
}

func TestAProgramStartedInAChosenFolderIsMovedIn(t *testing.T) {
	manager := splitMachine(t)
	folder := t.TempDir()
	entry := folder + "/"
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{entry}}); err != nil {
		t.Fatal(err)
	}

	// Put there after the policy, as an update puts a new version.
	path := programIn(t, filepath.Join(folder, mkdir(t, folder, "app-2")))
	command := run(t, path)

	if !eventually(func() bool { return inGroup(command.Process.Pid) }) {
		t.Fatal("the program started in the folder stayed out of the group")
	}
	if tracked := manager.Tracked([]string{entry}); !slices.Equal(tracked, []string{entry}) {
		t.Errorf("tracked %q, want the folder", tracked)
	}
	if folders := manager.Status().Folders; len(folders) != 1 || folders[0].Path != entry {
		t.Errorf("folders = %+v, want the chosen one", folders)
	}
}

// A sibling whose name starts like the folder's is not in it.
func TestAProgramBesideAChosenFolderStaysOut(t *testing.T) {
	manager := splitMachine(t)
	root := t.TempDir()
	folder := filepath.Join(root, "games")
	beside := filepath.Join(root, mkdir(t, root, "games-other"))
	mkdir(t, root, "games")
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{folder + "/"}}); err != nil {
		t.Fatal(err)
	}

	command := run(t, programIn(t, beside))
	followed := run(t, programIn(t, folder))
	if !eventually(func() bool { return inGroup(followed.Process.Pid) }) {
		t.Fatal("the program started in the folder after it stayed out of the group")
	}

	if inGroup(command.Process.Pid) {
		t.Error("a program beside the folder went into the group")
	}
}

func mkdir(t *testing.T, parent, name string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(parent, name), 0o755); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestAProgramStartedInABlockedFolderGoesIntoItsGroup(t *testing.T) {
	manager := splitMachine(t)
	folder := t.TempDir()
	if _, err := manager.Block([]string{folder + "/"}); err != nil {
		t.Fatal(err)
	}

	command := run(t, programIn(t, filepath.Join(folder, mkdir(t, folder, "app-2"))))

	if !eventually(func() bool { return inBlockedGroup(command.Process.Pid) }) {
		t.Error("the program started in the blocked folder stayed out of its group")
	}
}

// The window and the console in a folder the person chose keep the network.
func TestTheClientsOwnProgramInAChosenFolderIsSpared(t *testing.T) {
	manager := splitMachine(t)
	folder := t.TempDir()
	own := programIn(t, filepath.Join(folder, mkdir(t, folder, "verqis")))
	manager.SpareFromFolders([]string{own})
	if _, err := manager.Block([]string{folder + "/"}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{folder + "/"}}); err != nil {
		t.Fatal(err)
	}

	command := run(t, own)
	followed := run(t, programIn(t, filepath.Join(folder, mkdir(t, folder, "other"))))
	if !eventually(func() bool { return inBlockedGroup(followed.Process.Pid) }) {
		t.Fatal("the program started in the folder after it stayed out of the blocked group")
	}

	if inBlockedGroup(command.Process.Pid) || inGroup(command.Process.Pid) {
		t.Error("the client's own program was taken by the folder")
	}
}
