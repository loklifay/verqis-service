package splittunnel

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestAPathThatDoesNotConvertIsHandedBackAsChosen(t *testing.T) {
	programs, folders := expand([]string{`C:\a.exe`, `Z:\gone.exe`}, nil)
	named := namePrograms(programs, folders, func(path string) (string, error) {
		return DevicePath(path, testDrives)
	}, nil)

	if len(named.devices) != 1 || named.devices[0] != `\Device\HarddiskVolume3\a.exe` {
		t.Errorf("converted = %q, want the one on a mapped drive", named.devices)
	}
	if len(named.rejected) != 1 || named.rejected[0] != `Z:\gone.exe` {
		t.Errorf("rejected = %q, want the unmapped one as it was chosen", named.rejected)
	}
}

// fakeFolders answers a walk from a map, cut as the real walk cuts it.
func fakeFolders(contents map[string][]string) func(string) ([]string, bool, error) {
	return func(entry string) ([]string, bool, error) {
		found, ok := contents[entry]
		if !ok {
			return nil, false, os.ErrNotExist
		}
		if len(found) > ProgramLimit {
			return found[:ProgramLimit], true, nil
		}
		return found, false, nil
	}
}

func TestAFolderComesOutAsItsProgramsNamedByIt(t *testing.T) {
	programs, folders := expand([]string{`C:\Discord\`, `C:\a.exe`}, fakeFolders(map[string][]string{
		`C:\Discord\`: {`C:\Discord\app-1\Discord.exe`, `C:\Discord\Update.exe`},
	}))

	want := []chosenProgram{
		{path: `C:\a.exe`, chosen: `C:\a.exe`},
		{path: `C:\Discord\app-1\Discord.exe`, chosen: `C:\Discord\`, found: true},
		{path: `C:\Discord\Update.exe`, chosen: `C:\Discord\`, found: true},
	}
	if !slices.Equal(programs, want) {
		t.Errorf("programs = %+v, want %+v", programs, want)
	}
	if len(folders) != 1 || folders[0] != (Folder{Path: `C:\Discord\`, Programs: 2}) {
		t.Errorf("folders = %+v, want the one with two programs", folders)
	}
}

// A folder with nothing in it must match no process, as a program not installed
// does.
func TestAFolderWithNothingInItStandsForItself(t *testing.T) {
	programs, folders := expand([]string{`C:\Gone\`, `C:\Empty\`}, fakeFolders(map[string][]string{
		`C:\Empty\`: nil,
	}))

	want := []chosenProgram{
		{path: `C:\Gone\`, chosen: `C:\Gone\`},
		{path: `C:\Empty\`, chosen: `C:\Empty\`},
	}
	if !slices.Equal(programs, want) {
		t.Errorf("programs = %+v, want each folder as itself", programs)
	}
	for _, folder := range folders {
		if folder.Programs != 0 {
			t.Errorf("%s counts %d programs, want none", folder.Path, folder.Programs)
		}
	}
}

func singlePrograms(count int) []string {
	singles := make([]string, count)
	for index := range singles {
		singles[index] = fmt.Sprintf(`C:\single\%d.exe`, index)
	}
	return singles
}

func TestTheLimitCutsFoldersAndNeverASingleProgram(t *testing.T) {
	entries := append(singlePrograms(ProgramLimit-1), `C:\Big\`)
	programs, folders := expand(entries, fakeFolders(map[string][]string{
		`C:\Big\`: {`C:\Big\1.exe`, `C:\Big\2.exe`, `C:\Big\3.exe`},
	}))

	if len(programs) != ProgramLimit {
		t.Errorf("%d programs, want the limit of %d", len(programs), ProgramLimit)
	}
	if folders[0] != (Folder{Path: `C:\Big\`, Programs: 1, Truncated: true}) {
		t.Errorf("folder = %+v, want one program and the rest cut", folders[0])
	}
}

func TestAProgramNamedTwiceTakesOnePlaceOfTheLimit(t *testing.T) {
	singles := singlePrograms(ProgramLimit - 1)
	repeated := []string{`c:\SINGLE\0.exe`, `C:\single\1.exe`}
	for _, row := range []struct {
		name  string
		inBig []string
		added []string
		want  Folder
	}{
		{"one new among repeats", append(slices.Clone(repeated), `C:\Big\new.exe`),
			[]string{`C:\Big\new.exe`}, Folder{Path: `C:\Big\`, Programs: 3}},
		{"two new among repeats", append(slices.Clone(repeated), `C:\Big\1.exe`, `C:\Big\2.exe`),
			[]string{`C:\Big\1.exe`}, Folder{Path: `C:\Big\`, Programs: 3, Truncated: true}},
		{"repeats alone", repeated, nil, Folder{Path: `C:\Big\`, Programs: 2}},
	} {
		t.Run(row.name, func(t *testing.T) {
			programs, folders := expand(append(slices.Clone(singles), `C:\Big\`),
				fakeFolders(map[string][]string{`C:\Big\`: row.inBig}))

			var added []string
			for _, program := range programs[len(singles):] {
				added = append(added, program.path)
			}
			if !slices.Equal(added, row.added) {
				t.Errorf("the folder added %q, want %q", added, row.added)
			}
			if folders[0] != row.want {
				t.Errorf("folder = %+v, want %+v", folders[0], row.want)
			}
		})
	}
}

// The driver may be given one program twice, by a folder and by itself.
func TestAProgramNamedTwiceGoesToTheDriverOnce(t *testing.T) {
	programs, folders := expand([]string{`C:\Apps\app.exe`, `C:\Apps\`}, fakeFolders(map[string][]string{
		`C:\Apps\`: {`C:\Apps\app.exe`},
	}))
	lexical := func(path string) (string, error) { return DevicePath(path, testDrives) }
	named := namePrograms(programs, folders, lexical, lexical)

	if len(named.devices) != 1 {
		t.Errorf("devices = %q, want the program once", named.devices)
	}
	if len(named.rejected) != 0 {
		t.Errorf("rejected = %q, want neither entry", named.rejected)
	}
}

func TestAFolderNoneOfWhoseProgramsConvertIsRejectedAsChosen(t *testing.T) {
	programs, folders := expand([]string{`Z:\Games\`}, fakeFolders(map[string][]string{
		`Z:\Games\`: {`Z:\Games\a.exe`, `Z:\Games\b.exe`},
	}))
	lexical := func(path string) (string, error) { return DevicePath(path, testDrives) }
	named := namePrograms(programs, folders, lexical, lexical)

	if !slices.Equal(named.rejected, []string{`Z:\Games\`}) {
		t.Errorf("rejected = %q, want the folder once, as chosen", named.rejected)
	}
}

// finalTempDir is [testing.T.TempDir] as the kernel names it: a runner's TEMP
// may carry 8.3 names, which no final path does.
func finalTempDir(t *testing.T) string {
	t.Helper()
	final, err := finalDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return final
}

func writeProgram(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestAWalkFindsProgramsInSubfoldersAndNothingElse(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{`a.exe`, `b.COM`, `c.scr`, `sub\deeper\d.exe`} {
		writeProgram(t, filepath.Join(root, name))
	}
	for _, name := range []string{`lib.dll`, `run.ps1`, `readme.txt`, `noextension`} {
		writeProgram(t, filepath.Join(root, name))
	}

	found, truncated, err := scanFolder(root+`\`, ProgramLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 4 || truncated {
		t.Errorf("found %q, truncated %v; want the four programs", found, truncated)
	}

	found, truncated, err = scanFolder(root+`\`, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || !truncated {
		t.Errorf("found %q, truncated %v; want two and the rest cut", found, truncated)
	}
}

// Scoop's `current` is a junction: the walk names what it finds by the target,
// the name the kernel gives the image.
func TestAFolderBehindAJunctionIsWalkedAtItsTarget(t *testing.T) {
	root := finalTempDir(t)
	target := filepath.Join(root, "1.2.3")
	writeProgram(t, filepath.Join(target, "app.exe"))
	link := filepath.Join(root, "current")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}

	found, _, err := scanFolder(link+`\`, ProgramLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || filepath.Dir(found[0]) != target {
		t.Errorf("found %q, want app.exe under %s", found, target)
	}
}

// A junction inside the folder may lead back up it.
func TestAWalkDoesNotFollowAJunctionInside(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, filepath.Join(root, "app.exe"))
	link := filepath.Join(root, "loop")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, root).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}

	found, _, err := scanFolder(root+`\`, ProgramLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 {
		t.Errorf("found %q, want app.exe once", found)
	}
}

func TestAFolderThatIsNotThereIsNotWalked(t *testing.T) {
	_, _, err := scanFolder(filepath.Join(t.TempDir(), "gone")+`\`, ProgramLimit)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v, want the folder not found", err)
	}
	if _, _, err = scanFolder(`\\nas\games\`, ProgramLimit); !errors.Is(err, errNotAFolder) {
		t.Errorf("a share answered %v, want it left unread", err)
	}
}

// A session's policy follows a new program in its folder without the tunnel
// going down: the listener puts it in.
func TestANewProgramInAWatchedFolderIsTold(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, filepath.Join(root, "app-1", "app.exe"))
	entry := root + `\`

	moved := make(chan struct{}, 1)
	manager := &Manager{session: true, sessionPaths: []string{entry}}
	manager.OnFoldersMoved = func() {
		select {
		case moved <- struct{}{}:
		default:
		}
	}
	manager.mutex.Lock()
	manager.watchFoldersLocked()
	manager.mutex.Unlock()
	defer func() {
		manager.mutex.Lock()
		manager.sessionPaths = nil
		manager.watchFoldersLocked()
		manager.mutex.Unlock()
	}()
	if got := manager.Programs([]string{entry}); len(got) != 1 {
		t.Fatalf("programs = %q, want the one there", got)
	}

	writeProgram(t, filepath.Join(root, "app-2", "app.exe"))

	select {
	case <-moved:
	case <-time.After(10 * time.Second):
		t.Fatal("the new program was not told")
	}
	if got := manager.Programs([]string{entry}); len(got) != 2 {
		t.Errorf("programs = %q, want both versions", got)
	}
}

// A file that is not a program changes nothing the driver holds.
func TestAFileThatIsNotAProgramIsNotTold(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, filepath.Join(root, "app.exe"))
	entry := root + `\`

	moved := make(chan struct{}, 1)
	manager := &Manager{session: true, sessionPaths: []string{entry}}
	manager.OnFoldersMoved = func() { moved <- struct{}{} }
	manager.mutex.Lock()
	manager.watchFoldersLocked()
	manager.mutex.Unlock()
	defer func() {
		manager.mutex.Lock()
		manager.sessionPaths = nil
		manager.watchFoldersLocked()
		manager.mutex.Unlock()
	}()
	manager.Programs([]string{entry})

	writeProgram(t, filepath.Join(root, "cache.log"))

	select {
	case <-moved:
		t.Error("a log file was told as a new program")
	case <-time.After(3 * folderQuiet):
	}
}

// The window and the console in a folder the person chose keep the network.
func TestTheClientsOwnProgramIsNotTakenFromAFolder(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, filepath.Join(root, "game.exe"))
	own := filepath.Join(root, "Verqis", "verqis_client.exe")
	writeProgram(t, own)
	manager := &Manager{}
	manager.SpareFromFolders([]string{own})

	got := manager.Programs([]string{root + `\`})

	if len(got) != 1 || filepath.Base(got[0]) != "game.exe" {
		t.Errorf("programs = %q, want the game alone", got)
	}
}

// The client's program is left out of what the folder holds, before and after alike.
func TestAFolderHoldingTheClientsOwnProgramIsToldOnlyWhenItMoves(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, filepath.Join(root, "game.exe"))
	own := filepath.Join(root, "Verqis", "verqis_client.exe")
	writeProgram(t, own)
	entry := root + `\`

	told := 0
	manager := &Manager{session: true, sessionPaths: []string{entry}, OnFoldersMoved: func() { told++ }}
	manager.SpareFromFolders([]string{own})
	manager.mutex.Lock()
	manager.watchFoldersLocked()
	manager.mutex.Unlock()
	defer func() {
		manager.mutex.Lock()
		manager.sessionPaths = nil
		manager.watchFoldersLocked()
		manager.mutex.Unlock()
	}()
	manager.Programs([]string{entry})

	manager.folders.changes.dirty = map[string]bool{entry: true}
	manager.recountFolders()

	if told != 0 {
		t.Errorf("told %d times of a folder that holds what it held", told)
	}
}

// The first programs of the folder stay the same either side of the limit.
func TestAFolderCrossingTheLimitIsToldWithNothingAskedOfTheDriver(t *testing.T) {
	root := t.TempDir()
	for index := range ProgramLimit {
		writeProgram(t, filepath.Join(root, fmt.Sprintf("a%04d.exe", index)))
	}
	last := filepath.Join(root, "z.exe")
	entry := root + `\`

	told := 0
	driver := &fakeDriver{state: StateRunning}
	manager := &Manager{driver: driver, session: true, sessionPaths: []string{entry}}
	manager.OnFoldersMoved = func() {
		manager.mutex.Lock()
		defer manager.mutex.Unlock()
		told++
		if !manager.holdsLocked(addressesBefore, manager.sessionPaths) {
			t.Error("the same programs were taken for another policy")
		}
	}
	manager.mutex.Lock()
	manager.watchFoldersLocked()
	_, err := manager.configureLocked(addressesBefore, manager.sessionPaths)
	manager.mutex.Unlock()
	defer func() {
		manager.mutex.Lock()
		manager.sessionPaths = nil
		manager.watchFoldersLocked()
		manager.mutex.Unlock()
	}()
	if err != nil {
		t.Fatal(err)
	}

	recount := func(truncated bool, times int) {
		t.Helper()
		manager.folderChanged(entry)
		manager.recountFolders()
		manager.mutex.Lock()
		defer manager.mutex.Unlock()
		if reports := manager.folders.reports; told != times || len(reports) != 1 || reports[0].Truncated != truncated {
			t.Errorf("told %d times of %+v, want %d and truncated %v", told, reports, times, truncated)
		}
	}
	writeProgram(t, last)
	recount(true, 1)
	recount(true, 1)
	if err := os.Remove(last); err != nil {
		t.Fatal(err)
	}
	recount(false, 2)

	if len(driver.registered) != 1 {
		t.Errorf("the driver was given addresses %d times, want once", len(driver.registered))
	}
}

func TestANewProgramInABlockedFolderIsTold(t *testing.T) {
	root := t.TempDir()
	writeProgram(t, filepath.Join(root, "app.exe"))
	entry := root + `\`

	moved := make(chan struct{}, 1)
	manager := &Manager{}
	manager.OnFoldersMoved = func() {
		select {
		case moved <- struct{}{}:
		default:
		}
	}
	manager.FollowBlocked([]string{entry})
	defer manager.FollowBlocked(nil)
	manager.Programs([]string{entry})

	writeProgram(t, filepath.Join(root, "helper.exe"))

	select {
	case <-moved:
	case <-time.After(10 * time.Second):
		t.Fatal("the new program in the blocked folder was not told")
	}
}
