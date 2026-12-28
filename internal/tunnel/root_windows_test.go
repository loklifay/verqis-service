package tunnel

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestADirectoryAnOrdinaryAccountMadeIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Data")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if ensurePrivilegedOwner(path) == nil {
		t.Skip("the test runs elevated, so its own directory is privileged")
	}
	if err := createDataDirectory(path); err == nil {
		t.Error("a directory owned by an ordinary account was taken as the data directory")
	}
}

func TestAJunctionIsNotTheDataDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "elsewhere")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "Data")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}
	err := createDataDirectory(link)
	if err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a junction answered %v, want a refusal", err)
	}
}

func TestOnlyTheServiceAndAdministratorsOwnIt(t *testing.T) {
	for kind, want := range map[windows.WELL_KNOWN_SID_TYPE]bool{
		windows.WinLocalSystemSid:           true,
		windows.WinBuiltinAdministratorsSid: true,
		windows.WinBuiltinUsersSid:          false,
		windows.WinAuthenticatedUserSid:     false,
	} {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			t.Fatal(err)
		}
		if got := privilegedOwner(sid); got != want {
			t.Errorf("%s: privileged = %v, want %v", sid, got, want)
		}
	}
	if privilegedOwner(nil) {
		t.Error("no owner counted as privileged")
	}
}
