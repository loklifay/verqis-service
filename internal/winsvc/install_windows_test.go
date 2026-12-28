package winsvc

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"verqis-service/internal/jsonstore"
)

// ownRecord keeps what is set aside recorded under the current user for the
// length of the test.
func ownRecord(t *testing.T) {
	t.Helper()
	before, entries := removalRecord, autostartEntries
	removalRecord = removals{root: registry.CURRENT_USER, path: `Software\Verqis-test\` + t.Name()}
	autostartEntries = autostarts{
		users: registry.CURRENT_USER, usersPath: removalRecord.path + `\Users`,
		record: registry.CURRENT_USER, recordPath: removalRecord.path + `\Autostart`,
	}
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, removalRecord.path)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\Verqis-test`)
		removalRecord, autostartEntries = before, entries
	})
}

// clientData lays down the application's data directory with a file in it.
func clientData(t *testing.T) (directory, file string) {
	t.Helper()
	directory = filepath.Join(t.TempDir(), "io.verqis", "verqis_client")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(directory, "verqis_storage.json")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return directory, file
}

func TestRemoveUserDataRefusesAnythingElse(t *testing.T) {
	ownRecord(t)
	root := t.TempDir()
	for _, directory := range []string{
		root,
		filepath.Join(root, "verqis_client"),
		filepath.Join(root, "io.verqis"),
		filepath.Join(root, "io.verqis", "verqis_client", "servers"),
		`io.verqis\verqis_client`,
	} {
		if err := RemoveUserData(directory); err == nil {
			t.Errorf("removed %s", directory)
		}
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("the temporary directory is gone: %v", err)
	}
}

func TestRemoveUserDataTakesTheDirectoryWithEverythingInIt(t *testing.T) {
	ownRecord(t)
	data := filepath.Join(t.TempDir(), "io.verqis", "verqis_client")
	if err := os.MkdirAll(filepath.Join(data, "tray"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"verqis_storage.json", "flutter_secure_storage.dat"} {
		if err := os.WriteFile(filepath.Join(data, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := RemoveUserData(data); err != nil {
		t.Fatalf("RemoveUserData: %v", err)
	}
	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Fatalf("the directory is still there: %v", err)
	}
}

func TestRemoveUserDataAcceptsTheSamePathWrittenDifferently(t *testing.T) {
	ownRecord(t)
	data := filepath.Join(t.TempDir(), "IO.VERQIS", "Verqis_Client")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := RemoveUserData(data + `\`); err != nil {
		t.Fatalf("RemoveUserData: %v", err)
	}
	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Fatalf("the directory is still there: %v", err)
	}
}

// Making a junction needs no privilege.
func TestRemoveUserDataTakesAJunctionAndNotWhatItPointsAt(t *testing.T) {
	ownRecord(t)
	root := t.TempDir()
	elsewhere := filepath.Join(root, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(elsewhere, "keep.txt")
	if err := os.WriteFile(kept, []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}

	data := filepath.Join(root, "io.verqis", "verqis_client")
	if err := os.MkdirAll(filepath.Dir(data), 0o755); err != nil {
		t.Fatal(err)
	}
	made := exec.Command("cmd", "/c", "mklink", "/J", data, elsewhere)
	if output, err := made.CombinedOutput(); err != nil {
		t.Skipf("no junction to test with: %v: %s", err, output)
	}

	if err := RemoveUserData(data); err != nil {
		t.Fatalf("RemoveUserData: %v", err)
	}
	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Lstat(data); !os.IsNotExist(err) {
		t.Errorf("the junction is still there: %v", err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("what the junction pointed at went with it: %v", err)
	}
}

// A junction above the directory would take a SYSTEM removal into another
// profile's data of the same name.
func TestRemoveUserDataRefusesAPathThroughAJunction(t *testing.T) {
	ownRecord(t)
	root := t.TempDir()
	victim := filepath.Join(root, "victim", "io.verqis", "verqis_client")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(victim, "keep.txt")
	if err := os.WriteFile(kept, []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	through := filepath.Join(root, "through")
	made := exec.Command("cmd", "/c", "mklink", "/J", through, filepath.Join(root, "victim"))
	if output, err := made.CombinedOutput(); err != nil {
		t.Skipf("no junction to test with: %v: %s", err, output)
	}

	if err := RemoveUserData(filepath.Join(through, "io.verqis", "verqis_client")); err == nil {
		t.Error("a path through a junction was taken")
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("what lay behind the junction went: %v", err)
	}
}

func TestRemoveUserDataTakesTheCompanyDirectoryOnlyWhenEmpty(t *testing.T) {
	ownRecord(t)
	root := t.TempDir()
	company := filepath.Join(root, "io.verqis")
	if err := os.MkdirAll(filepath.Join(company, "verqis_client"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserData(filepath.Join(company, "verqis_client")); err != nil {
		t.Fatalf("RemoveUserData: %v", err)
	}
	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Stat(company); !os.IsNotExist(err) {
		t.Errorf("the empty company directory is still there: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(company, "verqis_client"), 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(company, "other_app")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserData(filepath.Join(company, "verqis_client")); err != nil {
		t.Fatalf("RemoveUserData: %v", err)
	}
	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a sibling went with the data: %v", err)
	}
}

func TestRemovedUserDataStaysUntilTheUninstallIsOverAndComesBackOnRollback(t *testing.T) {
	ownRecord(t)
	data, file := clientData(t)

	if err := RemoveUserData(data); err != nil {
		t.Fatalf("RemoveUserData: %v", err)
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Errorf("the directory is still in use where it was: %v", err)
	}
	if _, err := os.Stat(filepath.Join(data+removingSuffix, filepath.Base(file))); err != nil {
		t.Fatalf("the data went before the uninstall was over: %v", err)
	}

	if err := PutBackUserData(data); err != nil {
		t.Fatalf("PutBackUserData: %v", err)
	}
	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("the rollback did not bring the data back: %v", err)
	}
	if _, err := os.Lstat(data + removingSuffix); !os.IsNotExist(err) {
		t.Errorf("something is still set aside: %v", err)
	}
}

func TestDataThatCouldNotBePutBackIsNeverRemovedUnasked(t *testing.T) {
	ownRecord(t)
	data, file := clientData(t)
	if err := RemoveUserData(data); err != nil {
		t.Fatalf("RemoveUserData: %v", err)
	}
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := PutBackUserData(data); err == nil {
		t.Error("a rollback over a directory made since answered that it put the data back")
	}
	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Stat(filepath.Join(data+removingSuffix, filepath.Base(file))); err != nil {
		t.Errorf("data a rollback could not put back was removed: %v", err)
	}
}

func TestADirectoryInTheWayThatIsNotOursKeepsTheData(t *testing.T) {
	ownRecord(t)
	data, file := clientData(t)
	stranger := filepath.Join(data+removingSuffix, "keep.txt")
	if err := os.MkdirAll(filepath.Dir(stranger), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stranger, []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RemoveUserData(data); err == nil {
		t.Error("the data was set aside over a directory nobody recorded")
	}
	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	for _, kept := range []string{file, stranger} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("%s went: %v", kept, err)
		}
	}
}

func TestOnlyWhatAnUninstallSetsAsideIsEverRemoved(t *testing.T) {
	ownRecord(t)
	elsewhere := filepath.Join(t.TempDir(), "Documents")
	if err := os.MkdirAll(elsewhere+removingSuffix, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := removalRecord.add(elsewhere); err != nil {
		t.Fatal(err)
	}

	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Stat(elsewhere + removingSuffix); err != nil {
		t.Errorf("a directory no uninstall sets aside was removed: %v", err)
	}
	if listed, err := removalRecord.list(); err != nil || len(listed) != 0 {
		t.Errorf("the record still holds %v, %v", listed, err)
	}
}

func TestTheCopyThatFinishesTheRemovalLeavesOnlyItselfToTheBoot(t *testing.T) {
	ownRecord(t)
	data := filepath.Join(t.TempDir(), dataDirectoryName)
	if err := os.MkdirAll(filepath.Join(data, "Data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "Data", "session.dpapi"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removalRecord.setAside(data); err != nil {
		t.Fatal(err)
	}
	remover := filepath.Join(data+removingSuffix, removerName)
	if err := os.WriteFile(remover, []byte("MZ"), 0o600); err != nil {
		t.Fatal(err)
	}
	var atBoot []string
	executable, removeAtBoot = func() (string, error) { return remover, nil }, func(path string) error {
		atBoot = append(atBoot, path)
		return nil
	}
	t.Cleanup(func() { executable, removeAtBoot = os.Executable, scheduleAtBoot })

	if err := FinishRemovals(); err != nil {
		t.Fatalf("FinishRemovals: %v", err)
	}
	if _, err := os.Stat(filepath.Join(data+removingSuffix, "Data")); !os.IsNotExist(err) {
		t.Errorf("the data stayed beside the copy finishing its removal: %v", err)
	}
	if len(atBoot) != 2 || atBoot[0] != remover || atBoot[1] != data+removingSuffix {
		t.Errorf("left to the boot: %v, want the copy and then its directory", atBoot)
	}
	if listed, _ := removalRecord.list(); len(listed) != 1 {
		t.Errorf("the record holds %v, want the directory until it is gone", listed)
	}
}

// installSource lays out a service and the drivers it is installed with,
// leaving out [missing].
func installSource(t *testing.T, missing string) string {
	t.Helper()
	directory := t.TempDir()
	for _, name := range append([]string{"verqis-service.exe"}, driverNames...) {
		if name == missing {
			continue
		}
		if err := os.WriteFile(filepath.Join(directory, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(directory, "verqis-service.exe")
}

func TestASetShortOfADriverIsNotStaged(t *testing.T) {
	staged := filepath.Join(t.TempDir(), "Service.new")

	err := stage(installSource(t, "wintun.dll"), staged)

	if err == nil {
		t.Fatal("a set without wintun.dll was staged")
	}
}

func TestTheStagedSetTakesThePlaceOfTheInstalledOne(t *testing.T) {
	root := t.TempDir()
	target, staged := filepath.Join(root, "Service"), filepath.Join(root, "Service.new")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "wintun.dll"), []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stage(installSource(t, ""), staged); err != nil {
		t.Fatal(err)
	}

	machine := installer{target: target, rename: os.Rename}
	if err := machine.swapDirectory(staged, target+".old"); err != nil {
		t.Fatal(err)
	}

	if content, _ := os.ReadFile(filepath.Join(target, "wintun.dll")); string(content) != "wintun.dll" {
		t.Errorf("wintun.dll holds %q", content)
	}
	if content, _ := os.ReadFile(filepath.Join(target+".old", "wintun.dll")); string(content) != "before" {
		t.Errorf("the set before is not kept aside until the new service runs: %q", content)
	}
}

func TestAnInstallThatWentThroughLetsTheSetBeforeGo(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	serviceBefore(t, scm, target)
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: os.Rename}

	if err := machine.install(installSource(t, ""), t.TempDir()); err != nil {
		t.Fatal(err)
	}

	if content, _ := os.ReadFile(filepath.Join(target, "verqis-service.exe")); string(content) != "verqis-service.exe" {
		t.Errorf("the service holds %q", content)
	}
	if found := scm.services[ManagerName]; found == nil || !found.running {
		t.Errorf("the new service is %+v", found)
	}
	for _, left := range []string{target + ".new", target + ".old", machine.recordPath()} {
		if _, err := os.Stat(left); !os.IsNotExist(err) {
			t.Errorf("%s stays: %v", left, err)
		}
	}
}

func TestAFirstInstallThatDidNotStartLeavesNoDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	scm.refuseNew = true
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: os.Rename}

	if err := machine.install(installSource(t, ""), t.TempDir()); err == nil {
		t.Fatal("a service that did not start was kept")
	}

	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("the directory of a service that never started stays: %v", err)
	}
	if found := scm.services[ManagerName]; found != nil {
		t.Errorf("a service that never started stays registered: %+v", found)
	}
}

func TestAStagedSetThatDidNotMoveInLeavesTheInstalledOne(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "wintun.dll"), []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}

	machine := installer{target: target, rename: os.Rename}
	if err := machine.swapDirectory(filepath.Join(root, "Service.new"), target+".old"); err == nil {
		t.Fatal("a set that is not there moved in")
	}

	if content, _ := os.ReadFile(filepath.Join(target, "wintun.dll")); string(content) != "before" {
		t.Errorf("wintun.dll holds %q", content)
	}
}

// fakeServices is an SCM of one machine. A service starts only while its
// executable is there.
type fakeServices struct {
	services map[string]*serviceFound
	// refuseNew registers the new service and has it stop at once.
	refuseNew bool
	// refuseDelete stops a service and leaves it registered.
	refuseDelete bool
	// started runs once the new service is up.
	started func()
	// starting runs as any service is started, before it reads anything.
	starting func()
	// holding keeps a running service's executable open until it is stopped.
	holding bool
	held    map[string]*os.File
}

func newFakeServices() *fakeServices {
	return &fakeServices{services: map[string]*serviceFound{}, held: map[string]*os.File{}}
}

func (f *fakeServices) find(name string) (*serviceFound, error) {
	found, ok := f.services[name]
	if !ok {
		return nil, nil
	}
	copied := *found
	return &copied, nil
}

func (f *fakeServices) stopAndDelete(name string) error {
	found, ok := f.services[name]
	if !ok {
		return nil
	}
	found.running = false
	f.release(name)
	if f.refuseDelete {
		return errors.New("the service was stopped and not deleted")
	}
	delete(f.services, name)
	return nil
}

func (f *fakeServices) register(name string, config mgr.Config) error {
	if _, ok := f.services[name]; ok {
		return windows.ERROR_SERVICE_EXISTS
	}
	f.services[name] = &serviceFound{config: config}
	return nil
}

func (f *fakeServices) start(name string) error {
	found, ok := f.services[name]
	if !ok {
		return windows.ERROR_SERVICE_DOES_NOT_EXIST
	}
	if f.starting != nil {
		f.starting()
	}
	executable, _, _ := strings.Cut(strings.TrimPrefix(found.config.BinaryPathName, `"`), `"`)
	if _, err := os.Stat(executable); err != nil {
		return fmt.Errorf("service %q stopped: %w", name, err)
	}
	if f.holding {
		image, err := os.Open(executable)
		if err != nil {
			return err
		}
		f.held[name] = image
	}
	found.running = true
	return nil
}

func (f *fakeServices) release(name string) {
	if image, ok := f.held[name]; ok {
		image.Close()
		delete(f.held, name)
	}
}

func (f *fakeServices) installManager(executable string) error {
	if _, ok := f.services[ManagerName]; !ok {
		f.services[ManagerName] = &serviceFound{config: mgr.Config{BinaryPathName: `"` + executable + `"`}}
	}
	if f.refuseNew {
		return fmt.Errorf("service %q stopped with code 1", ManagerName)
	}
	if err := f.start(ManagerName); err != nil {
		return err
	}
	if f.started != nil {
		f.started()
	}
	return nil
}

// serviceBefore puts a running service in [directory] as `install` left it.
func serviceBefore(t *testing.T, scm *fakeServices, directory string) mgr.Config {
	t.Helper()
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(directory, "verqis-service.exe")
	if err := os.WriteFile(executable, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := mgr.Config{BinaryPathName: `"` + executable + `" --before`, DisplayName: "before"}
	scm.services[ManagerName] = &serviceFound{config: config, running: true}
	return config
}

// refusingRename refuses to move [from] while [refused] holds.
func refusingRename(from string, refused *bool) func(string, string) error {
	return func(source, destination string) error {
		if *refused && source == from {
			return errors.New("the directory is in use")
		}
		return os.Rename(source, destination)
	}
}

// assertServiceBefore checks the service before is back in [directory],
// registered as it was and running.
func assertServiceBefore(t *testing.T, scm *fakeServices, directory string, config mgr.Config) {
	t.Helper()
	if content, _ := os.ReadFile(filepath.Join(directory, "verqis-service.exe")); string(content) != "before" {
		t.Errorf("the service before holds %q", content)
	}
	found := scm.services[ManagerName]
	if found == nil || found.config.BinaryPathName != config.BinaryPathName ||
		found.config.DisplayName != config.DisplayName || !found.running {
		t.Errorf("the service before is registered as %+v", found)
	}
}

func TestAnInstallAfterOneThatCouldNotPutTheSetBackKeepsTheServiceBefore(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	config := serviceBefore(t, scm, target)
	scm.refuseNew = true
	refused := true
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: refusingRename(target+".old", &refused)}

	if err := machine.install(installSource(t, ""), t.TempDir()); err == nil {
		t.Fatal("a service that did not start was kept")
	}
	refused = false
	if err := machine.install(installSource(t, ""), t.TempDir()); err == nil {
		t.Fatal("a service that did not start was kept")
	}

	assertServiceBefore(t, scm, target, config)
}

func TestAServiceStoppedAndLeftRegisteredRunsAgain(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	config := serviceBefore(t, scm, target)
	scm.refuseDelete = true
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: os.Rename}

	if err := machine.install(installSource(t, ""), t.TempDir()); err == nil {
		t.Fatal("an install that could not take the service before down went through")
	}

	assertServiceBefore(t, scm, target, config)
	if _, err := os.Stat(target + ".new"); !os.IsNotExist(err) {
		t.Errorf("the staged set stays: %v", err)
	}
}

func TestAButtonInstallOverAnUnfinishedMsiRollbackKeepsItsClientDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Verqis", "Service")
	scm := newFakeServices()
	serviceBefore(t, scm, target)
	data := t.TempDir()
	before, client := filepath.Join(root, "Before"), filepath.Join(root, "Client")
	if err := recordClientDirectoryIn(data, before); err != nil {
		t.Fatal(err)
	}
	machine := installer{scm: scm, target: target, data: data, rename: os.Rename}
	// An MSI that took the service down and died before its rollback.
	if err := machine.removePrevious(filepath.Join(root, "Verqis", "verqis-service.exe")); err != nil {
		t.Fatal(err)
	}

	if err := machine.install(installSource(t, ""), client); err != nil {
		t.Fatal(err)
	}

	if recorded, _ := recordedClientDirectoryIn(data); recorded != client {
		t.Errorf("the client is recorded in %q, want %q", recorded, client)
	}
}

func TestAButtonInstallThatDidNotStartPutsTheClientDirectoryBack(t *testing.T) {
	for _, before := range []string{"", `C:\Before`} {
		t.Run(fmt.Sprintf("recorded %q", before), func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, "Service")
			scm := newFakeServices()
			serviceBefore(t, scm, target)
			scm.refuseNew = true
			data := t.TempDir()
			if before != "" {
				if err := recordClientDirectoryIn(data, before); err != nil {
					t.Fatal(err)
				}
			}
			machine := installer{scm: scm, target: target, data: data, rename: os.Rename}

			if err := machine.install(installSource(t, ""), filepath.Join(root, "Client")); err == nil {
				t.Fatal("a service that did not start was kept")
			}

			if recorded, _ := recordedClientDirectoryIn(data); recorded != before {
				t.Errorf("the client is recorded in %q, want %q", recorded, before)
			}
		})
	}
}

func TestTheServiceBeforeStartsAgainWithItsClientDirectoryBack(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	serviceBefore(t, scm, target)
	scm.refuseNew = true
	data := t.TempDir()
	before := filepath.Join(root, "Before")
	if err := recordClientDirectoryIn(data, before); err != nil {
		t.Fatal(err)
	}
	var seen []string
	scm.starting = func() {
		recorded, _ := recordedClientDirectoryIn(data)
		seen = append(seen, recorded)
	}
	machine := installer{scm: scm, target: target, data: data, rename: os.Rename}

	if err := machine.install(installSource(t, ""), filepath.Join(root, "Client")); err == nil {
		t.Fatal("a service that did not start was kept")
	}

	if len(seen) != 1 || seen[0] != before {
		t.Errorf("the service before started with the client recorded in %q, want %q", seen, before)
	}
}

// A record left uncommitted has the next install take the new service down, so
// an install it could not be committed in is not one that went through.
func TestAnInstallThatCouldNotBeCommittedGivesWayToTheServiceBefore(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	config := serviceBefore(t, scm, target)
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: os.Rename,
		saveRecord: func(path string, record previousRecord) error {
			if record.Committed {
				return errors.New("the disk is full")
			}
			return jsonstore.Save(path, record)
		}}

	if err := machine.install(installSource(t, ""), t.TempDir()); err == nil {
		t.Fatal("an install that was not committed went through")
	}
	assertServiceBefore(t, scm, target, config)

	machine.saveRecord = nil
	if err := machine.install(installSource(t, "wintun.dll"), t.TempDir()); err == nil {
		t.Fatal("a set without wintun.dll was installed")
	}
	assertServiceBefore(t, scm, target, config)
}

func TestFilesBeforeLeftBehindDoNotUndoTheInstall(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	serviceBefore(t, scm, target)
	var held *os.File
	scm.started = func() {
		var err error
		if held, err = os.Open(filepath.Join(target+".old", "verqis-service.exe")); err != nil {
			t.Fatal(err)
		}
	}
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: os.Rename}

	if err := machine.install(installSource(t, ""), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target + ".old"); err != nil {
		t.Fatalf("the files before went while held: %v", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	scm.started = nil
	if err := machine.install(installSource(t, "wintun.dll"), t.TempDir()); err == nil {
		t.Fatal("a set without wintun.dll was installed")
	}

	if content, _ := os.ReadFile(filepath.Join(target, "verqis-service.exe")); string(content) != "verqis-service.exe" {
		t.Errorf("the service holds %q", content)
	}
	if found := scm.services[ManagerName]; found == nil || !found.running {
		t.Errorf("the new service is %+v", found)
	}
	if _, err := os.Stat(target + ".old"); !os.IsNotExist(err) {
		t.Errorf("the files before stay: %v", err)
	}
}

// errInterrupted stands for the installing process dying where it is raised.
var errInterrupted = errors.New("the installing process died")

// diesBeforeCommitting saves every record but the committed one, where the
// installing process dies.
func diesBeforeCommitting(path string, record previousRecord) error {
	if record.Committed {
		panic(errInterrupted)
	}
	return jsonstore.Save(path, record)
}

func installUntilItDies(t *testing.T, machine installer) {
	t.Helper()
	defer func() {
		if recovered := recover(); recovered != errInterrupted {
			panic(recovered)
		}
	}()
	err := machine.install(installSource(t, ""), t.TempDir())
	t.Fatalf("the install was not interrupted: %v", err)
}

// The new service runs from the directory the service before goes back to, and
// its image cannot be deleted while it does.
func TestAnInstallThatDiedBeforeItsCommitGivesWayToTheServiceBefore(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	scm.holding = true
	t.Cleanup(func() { scm.release(ManagerName) })
	config := serviceBefore(t, scm, target)
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: os.Rename,
		saveRecord: diesBeforeCommitting}

	installUntilItDies(t, machine)
	machine.saveRecord = nil
	if err := machine.install(installSource(t, "wintun.dll"), t.TempDir()); err == nil {
		t.Fatal("a set without wintun.dll was installed")
	}

	assertServiceBefore(t, scm, target, config)
}

// A service before registered by the button has the path the new one gets,
// but the registration standing is still the new one's.
func TestTheNewRegistrationIsNotTakenForTheOneBefore(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")
	scm := newFakeServices()
	serviceBefore(t, scm, target)
	config := mgr.Config{BinaryPathName: `"` + filepath.Join(target, "verqis-service.exe") + `"`, DisplayName: "before"}
	scm.services[ManagerName].config = config
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: os.Rename,
		saveRecord: diesBeforeCommitting}

	installUntilItDies(t, machine)
	if err := machine.settlePrevious(); err != nil {
		t.Fatal(err)
	}

	assertServiceBefore(t, scm, target, config)
}
