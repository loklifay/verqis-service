package winsvc

import (
	"os"
	"path/filepath"
	"testing"
)

func TestADirectorySetAsideComesBackWhereItWas(t *testing.T) {
	root := t.TempDir()
	target, aside := filepath.Join(root, "Service"), filepath.Join(root, "Service.before-msi")
	if err := os.MkdirAll(aside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aside, "verqis-service.exe"), []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}

	machine := installer{target: target, rename: os.Rename}
	if err := machine.putBack(previousRecord{SetAside: aside}); err != nil {
		t.Fatal(err)
	}

	if content, _ := os.ReadFile(filepath.Join(target, "verqis-service.exe")); string(content) != "before" {
		t.Errorf("the service put back holds %q", content)
	}
	if _, err := os.Stat(aside); !os.IsNotExist(err) {
		t.Errorf("the directory set aside stays: %v", err)
	}
}

func TestNothingSetAsidePutsNothingBack(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Service")

	machine := installer{target: target, rename: os.Rename}
	if err := machine.putBack(previousRecord{SetAside: filepath.Join(root, "Service.before-msi")}); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("a directory appeared: %v", err)
	}
}

func TestAnMsiInstallAfterARollbackThatCouldNotPutTheSetBackKeepsTheServiceBefore(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Verqis", "Service")
	scm := newFakeServices()
	config := serviceBefore(t, scm, target)
	refused := true
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: refusingRename(target+".before-msi", &refused)}
	packaged := filepath.Join(root, "Verqis", "verqis-service.exe")

	if err := machine.removePrevious(packaged); err != nil {
		t.Fatal(err)
	}
	starts := 0
	scm.starting = func() { starts++ }
	if err := machine.restorePrevious(); err == nil {
		t.Fatal("a rollback that could not put the directory back went through")
	}
	if starts != 0 {
		t.Errorf("the service was started %d times before its directory was back", starts)
	}
	refused = false
	if err := machine.removePrevious(packaged); err != nil {
		t.Fatal(err)
	}
	if err := machine.restorePrevious(); err != nil {
		t.Fatal(err)
	}

	assertServiceBefore(t, scm, target, config)
}

// The commit of an MSI is written before Windows Installer finishes, and a
// rollback after it must still be finished by the next install.
func TestARollbackAfterTheCommitWasWrittenIsStillFinishedByTheNextInstall(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Verqis", "Service")
	scm := newFakeServices()
	config := serviceBefore(t, scm, target)
	refused := true
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: refusingRename(target+".before-msi", &refused)}
	packaged := filepath.Join(root, "Verqis", "verqis-service.exe")

	if err := machine.removePrevious(packaged); err != nil {
		t.Fatal(err)
	}
	if err := machine.commitPrevious(); err != nil {
		t.Fatal(err)
	}
	if err := machine.restorePrevious(); err == nil {
		t.Fatal("a rollback that could not put the directory back went through")
	}
	refused = false
	if err := machine.removePrevious(packaged); err != nil {
		t.Fatal(err)
	}
	if err := machine.restorePrevious(); err != nil {
		t.Fatal(err)
	}

	assertServiceBefore(t, scm, target, config)
}

func TestACommittedMsiInstallLetsTheDirectoryBeforeGoOnlyWhenAsked(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "Verqis", "Service")
	scm := newFakeServices()
	serviceBefore(t, scm, target)
	machine := installer{scm: scm, target: target, data: t.TempDir(), rename: os.Rename}

	if err := machine.removePrevious(filepath.Join(root, "Verqis", "verqis-service.exe")); err != nil {
		t.Fatal(err)
	}
	if err := machine.commitPrevious(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target + ".before-msi"); err != nil {
		t.Fatalf("the directory before went with the commit: %v", err)
	}
	if err := machine.letGoPrevious(); err != nil {
		t.Fatal(err)
	}

	for _, left := range []string{target + ".before-msi", machine.recordPath()} {
		if _, err := os.Stat(left); !os.IsNotExist(err) {
			t.Errorf("%s stays: %v", left, err)
		}
	}
}
