package splittunnel

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"verqis-service/internal/route"
)

// splitMachine skips where the kernel or the account cannot split: the test
// needs root, cgroup v2 and BPF, as the service does.
func splitMachine(t *testing.T) *Manager {
	t.Helper()
	if os.Geteuid() != 0 || !kernelCan() {
		t.Skip("needs root, cgroup v2 and BPF")
	}
	manager := NewManager("")
	t.Cleanup(manager.Release)
	return manager
}

// program copies sleep under a name of the test's own, so nothing else on the
// machine runs it.
func program(t *testing.T) string {
	t.Helper()
	return programIn(t, t.TempDir())
}

func programIn(t *testing.T, directory string) string {
	t.Helper()
	source, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep to run")
	}
	content, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "chosen")
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func run(t *testing.T, path string) *exec.Cmd {
	t.Helper()
	command := exec.Command(path, "30")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	return command
}

func inGroup(pid int) bool {
	path, ok := cgroupOf(pid)
	return ok && path == "/"+groupName
}

func eventually(condition func() bool) bool {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if condition() {
			return true
		}
	}
	return false
}

func TestARunningChosenProgramMovesIntoTheGroup(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	command := run(t, path)

	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{path}}); err != nil {
		t.Fatal(err)
	}

	if !inGroup(command.Process.Pid) {
		t.Error("the running program stayed out of the group")
	}
	if tracked := manager.Tracked([]string{path}); !slices.Equal(tracked, []string{path}) {
		t.Errorf("tracked %q", tracked)
	}
}

func TestAChosenProgramStartedLaterIsMovedIn(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{path}}); err != nil {
		t.Fatal(err)
	}

	command := run(t, path)

	if !eventually(func() bool { return inGroup(command.Process.Pid) }) {
		t.Error("the program started after the policy stayed out of the group")
	}
}

func TestAStartTheFullQueueDroppedIsCaughtUpWith(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	command := run(t, path)
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{path}}); err != nil {
		t.Fatal(err)
	}
	manager.mutex.Lock()
	manager.group.sendBack(command.Process.Pid)
	manager.mutex.Unlock()

	manager.missed()

	if !inGroup(command.Process.Pid) {
		t.Error("a process whose start was dropped stayed out of the group")
	}
}

func TestAWatcherWhoseReadFailedIsRaisedAgain(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{path}}); err != nil {
		t.Fatal(err)
	}
	manager.mutex.Lock()
	dead := manager.watcher
	manager.mutex.Unlock()

	manager.watcherEnded(dead, unix.EIO)

	command := run(t, path)
	if !eventually(func() bool { return inGroup(command.Process.Pid) }) {
		t.Error("the program started after the watcher failed stayed out of the group")
	}
}

// fileSystemOfItsOwn mounts a tmpfs, a file system no other test path lives on.
func fileSystemOfItsOwn(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := unix.Mount("tmpfs", directory, "tmpfs", 0, ""); err != nil {
		t.Skipf("no tmpfs to mount here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(directory, unix.MNT_DETACH) })
	return directory
}

// markedFileSystems counts the file system marks the kernel holds for the
// watcher, as its fdinfo lists them.
func markedFileSystems(t *testing.T, manager *Manager) int {
	t.Helper()
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.watcher == nil {
		return 0
	}
	info, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(manager.watcher.descriptor))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(info), "sdev:")
}

func TestAFileSystemNoListNamesIsNoLongerWatched(t *testing.T) {
	manager := splitMachine(t)
	first, second := program(t), programIn(t, fileSystemOfItsOwn(t))
	if err := manager.Apply(Plan{Mode: ModeInclude, Paths: []string{first}}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Block([]string{second}); err != nil {
		t.Fatal(err)
	}
	if marked := markedFileSystems(t, manager); marked != 2 {
		t.Fatalf("%d file systems watched for two lists on two", marked)
	}

	if err := manager.Apply(Plan{Mode: ModeInclude, Paths: []string{second}}); err != nil {
		t.Fatal(err)
	}
	if marked := markedFileSystems(t, manager); marked != 1 {
		t.Errorf("%d file systems watched for both lists on one", marked)
	}
	if _, err := manager.Block(nil); err != nil {
		t.Fatal(err)
	}
	if marked := markedFileSystems(t, manager); marked != 1 {
		t.Errorf("%d file systems watched once the split alone names the one", marked)
	}

	command := run(t, second)
	if !eventually(func() bool { return inGroup(command.Process.Pid) }) {
		t.Error("the program on the file system kept stayed out of the group")
	}
}

func TestAWatcherThatCannotBeRaisedAgainIsTriedLater(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{path}}); err != nil {
		t.Fatal(err)
	}
	refusals := 1
	t.Cleanup(func() { startWatcher = watchExecs })
	startWatcher = func(events execEvents) (*execWatcher, error) {
		if refusals > 0 {
			refusals--
			return nil, unix.EMFILE
		}
		return watchExecs(events)
	}
	manager.mutex.Lock()
	dead := manager.watcher
	manager.mutex.Unlock()

	manager.watcherEnded(dead, unix.EIO)
	if !manager.Status().Partial {
		t.Error("the split without a watcher reads as whole")
	}

	command := run(t, path)
	deadline := time.Now().Add(raiseFirst + 3*time.Second)
	for !inGroup(command.Process.Pid) {
		if time.Now().After(deadline) {
			t.Fatal("the program started after the watcher failed stayed out of the group")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if manager.Status().Partial {
		t.Error("the split with its watcher raised again still reads as partial")
	}
}

func TestAChosenProgramWhoseFileSystemGoesUnmarkedLeavesTheSplitPartial(t *testing.T) {
	manager := splitMachine(t)
	kept, lost := program(t), program(t)
	if err := manager.Apply(Plan{Mode: ModeInclude, Paths: []string{kept, lost}}); err != nil {
		t.Fatal(err)
	}
	if manager.Status().Partial {
		t.Fatal("a split with both programs watched reads as partial")
	}
	if err := os.RemoveAll(filepath.Dir(lost)); err != nil {
		t.Fatal(err)
	}
	manager.mutex.Lock()
	dead := manager.watcher
	manager.mutex.Unlock()

	manager.watcherEnded(dead, unix.EIO)
	if !manager.Status().Partial {
		t.Error("a chosen program left unmarked reads as whole")
	}

	if err := manager.Apply(Plan{Mode: ModeInclude, Paths: []string{kept}}); err != nil {
		t.Fatal(err)
	}
	if manager.Status().Partial {
		t.Error("a list naming only watched programs still reads as partial")
	}
}

func TestAnOtherProgramStaysOut(t *testing.T) {
	manager := splitMachine(t)
	chosen, other := program(t), program(t)
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{chosen}}); err != nil {
		t.Fatal(err)
	}

	command := run(t, other)
	followed := run(t, chosen)
	if !eventually(func() bool { return inGroup(followed.Process.Pid) }) {
		t.Fatal("the chosen program started after stayed out of the group")
	}

	if inGroup(command.Process.Pid) {
		t.Error("a program nobody chose went into the group")
	}
}

func TestAProgramTakenOffTheListLeavesTheGroupInEitherMode(t *testing.T) {
	for _, mode := range []Mode{ModeExclude, ModeInclude} {
		t.Run(string(mode), func(t *testing.T) {
			manager := splitMachine(t)
			dropped, kept := program(t), program(t)
			leaving, staying := run(t, dropped), run(t, kept)
			origin, _ := cgroupOf(leaving.Process.Pid)
			if err := manager.Apply(Plan{Mode: mode, Paths: []string{dropped, kept}}); err != nil {
				t.Fatal(err)
			}

			if err := manager.Apply(Plan{Mode: mode, Paths: []string{kept}}); err != nil {
				t.Fatal(err)
			}

			if back, _ := cgroupOf(leaving.Process.Pid); back != origin {
				t.Errorf("the process taken off the list is in %s, it came from %s", back, origin)
			}
			if !inGroup(staying.Process.Pid) {
				t.Error("the program the list still names left the group")
			}
		})
	}
}

func TestASocketInTheGroupCarriesTheModesMark(t *testing.T) {
	for _, mode := range []struct {
		mode Mode
		mark int
	}{{ModeExclude, route.ExcludedMark}, {ModeInclude, route.ChosenMark}} {
		manager := splitMachine(t)
		path := program(t)
		if err := manager.Apply(Plan{Mode: mode.mode, Paths: []string{path}}); err != nil {
			t.Fatal(err)
		}
		// This test's own process stands in for a chosen one.
		if err := manager.group.move(os.Getpid()); err != nil {
			t.Fatal(err)
		}

		socket, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		mark, err := unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_MARK)
		unix.Close(socket)
		manager.Release()

		if err != nil || mark != mode.mark {
			t.Errorf("%s: mark %#x (%v), want %#x", mode.mode, mark, err, mode.mark)
		}
	}
}

func TestReleaseSendsTheProcessesBackAndRemovesTheGroup(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	command := run(t, path)
	origin, _ := cgroupOf(command.Process.Pid)
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{path}}); err != nil {
		t.Fatal(err)
	}

	manager.Release()

	if back, _ := cgroupOf(command.Process.Pid); back != origin {
		t.Errorf("the process is in %s, it came from %s", back, origin)
	}
	if _, err := os.Stat(filepath.Join(CgroupRoot, groupName)); !os.IsNotExist(err) {
		t.Errorf("the group is still there: %v", err)
	}
}

func TestAPathThatIsGoneIsRejected(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	gone := filepath.Join(t.TempDir(), "gone")

	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{path, gone}}); err != nil {
		t.Fatal(err)
	}

	if rejected := manager.Rejected(); !slices.Equal(rejected, []string{gone}) {
		t.Errorf("rejected %q", rejected)
	}
}

func TestDescendantsOfAChosenProcessGoWithIt(t *testing.T) {
	all := []linuxProcess{
		{id: 1, parent: 0, programs: []string{"/sbin/init"}},
		{id: 10, parent: 1, programs: []string{"/usr/bin/browser"}},
		{id: 11, parent: 10, programs: []string{"/usr/lib/browser/helper"}},
		{id: 12, parent: 11, programs: []string{"/usr/lib/browser/renderer"}},
		{id: 20, parent: 1, programs: []string{"/usr/bin/editor"}},
	}

	picked := withDescendants(all, func(process linuxProcess) bool {
		return process.programs[0] == "/usr/bin/browser"
	})

	if !slices.Equal(picked, []int{10, 11, 12}) {
		t.Errorf("picked %v", picked)
	}
}

func TestOnlyTheMembersNoLongerWantedAreSentBack(t *testing.T) {
	previous := CgroupRoot
	CgroupRoot = t.TempDir()
	t.Cleanup(func() { CgroupRoot = previous })
	split := &group{name: groupName, path: filepath.Join(CgroupRoot, groupName), origins: map[int]string{}}
	origin := filepath.Join(CgroupRoot, "session.slice")
	// The kernel does not promise an order of the members.
	for directory, members := range map[string]string{split.path: "40\n10\n30\n20\n", origin: ""} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "cgroup.procs"), []byte(members), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, pid := range []int{10, 20, 30, 40} {
		split.origins[pid] = "/session.slice"
	}

	if sent := split.keep([]int{5, 10, 30, 50}); sent != 2 {
		t.Errorf("%d processes sent back, want 2", sent)
	}

	left := slices.Sorted(maps.Keys(split.origins))
	if !slices.Equal(left, []int{10, 30}) {
		t.Errorf("the group still answers for %v, want the two wanted", left)
	}
	back, err := os.ReadFile(filepath.Join(origin, "cgroup.procs"))
	if err != nil || string(back) != "20" {
		t.Errorf("the last process went back as %q, %v", back, err)
	}
}

func TestTheKillSwitchsChosenProgramsAreMarkedWithoutASession(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	command := run(t, path)

	if err := manager.Track([]string{path}); err != nil {
		t.Fatal(err)
	}

	if !inGroup(command.Process.Pid) || manager.mark != route.ChosenMark {
		t.Errorf("in the group %v, mark %#x", inGroup(command.Process.Pid), manager.mark)
	}
}

// Without a tunnel the kill switch lets through whatever carries no mark: a
// chosen program left unfollowed would pass, so a list taken only in part is
// refused and the whole machine held.
func TestAKillSwitchListFollowedOnlyInPartIsRefused(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	gone := filepath.Join(t.TempDir(), "gone")

	if err := manager.Track([]string{path, gone}); err == nil {
		t.Error("a list with a program nobody follows was taken")
	}
	if err := manager.Track([]string{path}); err != nil {
		t.Errorf("the list followed in full was refused: %v", err)
	}
}

func TestASessionTakesTheGroupAndHandsItBack(t *testing.T) {
	manager := splitMachine(t)
	chosen, excluded := program(t), program(t)
	if err := manager.Track([]string{chosen}); err != nil {
		t.Fatal(err)
	}

	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{excluded}}); err != nil {
		t.Fatal(err)
	}
	if manager.mark != route.ExcludedMark || len(manager.chosen) != 1 {
		t.Errorf("the session runs with mark %#x over %d programs", manager.mark, len(manager.chosen))
	}
	if err := manager.Track(nil); err != nil || manager.group == nil {
		t.Errorf("the kill switch ending its list took the session's group: %v", err)
	}
	if err := manager.Track([]string{chosen}); err != nil {
		t.Fatal(err)
	}

	manager.Clear()

	if manager.group == nil || manager.mark != route.ChosenMark {
		t.Error("the end of the session did not hand the group back to the kill switch")
	}
	if err := manager.Track(nil); err != nil || manager.group != nil {
		t.Errorf("an empty list left the group: %v", err)
	}
}

func inBlockedGroup(pid int) bool {
	path, ok := cgroupOf(pid)
	return ok && path == "/"+blockedGroupName
}

func TestABlockedProgramGoesIntoAGroupOfItsOwnAndItsSocketsCarryTheMark(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	command := run(t, path)

	if _, err := manager.Block([]string{path}); err != nil {
		t.Fatal(err)
	}
	if !inBlockedGroup(command.Process.Pid) {
		t.Fatal("the running blocked program stayed out of its group")
	}
	later := run(t, path)
	if !eventually(func() bool { return inBlockedGroup(later.Process.Pid) }) {
		t.Error("the blocked program started later stayed out of its group")
	}

	// This test's own process stands in for a blocked one.
	if err := manager.blocked.move(os.Getpid()); err != nil {
		t.Fatal(err)
	}
	socket, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	mark, err := unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_MARK)
	unix.Close(socket)
	manager.Release()
	if err != nil || mark != route.BlockedMark {
		t.Errorf("mark %#x (%v), want %#x", mark, err, route.BlockedMark)
	}
}

func TestABlockedProgramStaysBlockedWhenTheSplitNamesItToo(t *testing.T) {
	manager := splitMachine(t)
	path := program(t)
	if _, err := manager.Block([]string{path}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{path}}); err != nil {
		t.Fatal(err)
	}

	command := run(t, path)
	followed := run(t, path)
	if !eventually(func() bool { return inBlockedGroup(followed.Process.Pid) }) {
		t.Fatal("the program started after stayed out of the blocked group")
	}

	if !inBlockedGroup(command.Process.Pid) {
		t.Error("the split took a program the block names")
	}
}

func TestAProgramTakenOffTheBlockedListLeavesAndTheSplitKeepsItsWatch(t *testing.T) {
	manager := splitMachine(t)
	blocked, kept, chosen := program(t), program(t), program(t)
	running, staying := run(t, blocked), run(t, kept)
	origin, _ := cgroupOf(running.Process.Pid)
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{chosen}}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Block([]string{blocked, kept}); err != nil {
		t.Fatal(err)
	}

	if named, err := manager.Block([]string{kept, kept + "-gone"}); err != nil || named != 1 {
		t.Fatalf("named %d of two, one gone: %v", named, err)
	}
	if back, _ := cgroupOf(running.Process.Pid); back != origin {
		t.Errorf("the process taken off the list is in %s, it came from %s", back, origin)
	}
	if !inBlockedGroup(staying.Process.Pid) {
		t.Error("the program the list still names left its group")
	}

	if _, err := manager.Block([]string{chosen + "-gone"}); err == nil {
		t.Error("a list naming nothing that exists was taken")
	}
	if inBlockedGroup(staying.Process.Pid) {
		t.Error("a list naming nothing left a process blocked")
	}
	if _, err := os.Stat(filepath.Join(CgroupRoot, blockedGroupName)); !os.IsNotExist(err) {
		t.Errorf("the blocked group is still there: %v", err)
	}
	command := run(t, chosen)
	if !eventually(func() bool { return inGroup(command.Process.Pid) }) {
		t.Error("ending the block stopped the split hearing its programs start")
	}
}

func TestAProgramIsAnsweredForByTheListInForce(t *testing.T) {
	manager := splitMachine(t)
	game := program(t)
	folder := filepath.Dir(game) + "/"
	if err := manager.Apply(Plan{Mode: ModeExclude, Paths: []string{folder}}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Block([]string{game}); err != nil {
		t.Fatal(err)
	}

	if answer := manager.Chosen(game); answer != (Membership{Entry: folder, InForce: true}) {
		t.Errorf("a program of the chosen folder is %+v", answer)
	}
	if answer := manager.Chosen(filepath.Dir(game) + "2/game"); answer != (Membership{InForce: true}) {
		t.Errorf("a program beside the folder is %+v", answer)
	}
	if answer := manager.Blocked(game); answer != (Membership{Entry: game, InForce: true}) {
		t.Errorf("the blocked program is %+v", answer)
	}
	manager.Release()
	if answer := manager.Chosen(game); answer != (Membership{}) {
		t.Errorf("after the release it is %+v", answer)
	}
}
