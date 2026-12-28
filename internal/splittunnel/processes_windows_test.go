package splittunnel

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// The test's own process is certain to be there.
func TestTheImagePathOfAProcessThatIsThere(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("this test does not know its own path: %v", err)
	}

	path := imagePath(uint32(os.Getpid()), 0)
	if path == "" {
		t.Fatal("the process asking about itself was not answered")
	}
	if !strings.EqualFold(filepath.Base(path), filepath.Base(executable)) {
		t.Errorf("imagePath = %q, want the path of %q", path, executable)
	}
}

// `go test` is still running, so this test's own parent link is one to keep.
func TestTheSnapshotKeepsALiveParent(t *testing.T) {
	processes, err := Snapshot()
	if err != nil {
		t.Fatalf("no snapshot: %v", err)
	}
	for _, process := range processes {
		if process.ID != uint32(os.Getpid()) {
			continue
		}
		if process.Created == 0 {
			t.Error("the creation time of this process was not read")
		}
		if process.ParentID != uint32(os.Getppid()) {
			t.Errorf("parent = %d, want %d", process.ParentID, os.Getppid())
		}
		return
	}
	t.Fatal("this process is not in the snapshot")
}

func TestAProcessThatIsNotThereHasNoPath(t *testing.T) {
	if path := imagePath(0xFFFFFFF0, 0); path != "" {
		t.Errorf("imagePath of nothing = %q", path)
	}
}

func TestTheDeviceBehindADriveLetter(t *testing.T) {
	device, err := dosDevice("C:")
	if err != nil {
		t.Fatalf("the system drive names no device: %v", err)
	}
	if !strings.HasPrefix(device, `\Device\`) {
		t.Errorf("device = %q, want a device name", device)
	}

	if _, err = dosDevice("Ф:"); err == nil {
		t.Error("a letter no drive has named a device")
	}
}

// The kernel names an image by where its file is, not by the junction it was
// started through, as a Scoop `current` directory is.
func TestDevicePathOfAProgramBehindAJunctionIsItsImagePath(t *testing.T) {
	root := finalTempDir(t)
	target := filepath.Join(root, "1.2.3")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(target, "app.exe"), program, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "current")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}

	started := exec.Command(filepath.Join(link, "app.exe"))
	started.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	if err = started.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = started.Process.Kill()
		_ = started.Wait()
	}()

	image := imagePath(uint32(started.Process.Pid), processNameNative)
	got, err := devicePath(filepath.Join(link, "app.exe"))
	if err != nil {
		t.Fatalf("devicePath: %v", err)
	}
	if !strings.EqualFold(got, image) {
		t.Errorf("devicePath = %q, the kernel names the image %q", got, image)
	}
}

// A program chosen before it is installed is named as it was spelled.
func TestDevicePathOfAMissingProgramIsTheSpelledOne(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone.exe")
	spelled, err := DevicePath(missing, dosDevice)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := devicePath(missing); err != nil || got != spelled {
		t.Errorf("devicePath = %q, %v; want %q", got, err, spelled)
	}
}

// A symbolic link may lead to a share, which this service must not be sent to.
func TestDevicePathDoesNotFollowASymbolicLink(t *testing.T) {
	root := t.TempDir()
	program := filepath.Join(root, "app.exe")
	if err := os.WriteFile(program, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.exe")
	if err := os.Symlink(program, link); err != nil {
		t.Skipf("no symbolic link: %v", err)
	}

	spelled, err := DevicePath(link, dosDevice)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := devicePath(link); err != nil || got != spelled {
		t.Errorf("devicePath = %q, %v; want %q", got, err, spelled)
	}
}
