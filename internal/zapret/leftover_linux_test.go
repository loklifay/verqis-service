package zapret

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNoRecordEndsNothing(t *testing.T) {
	if err := EndLeftover(t.TempDir()); err != nil {
		t.Fatalf("an empty directory reads %v", err)
	}
}

func TestAProcessGivenTheRecordedPidLaterIsLeftAlone(t *testing.T) {
	other := exec.Command("sleep", "60")
	if err := other.Start(); err != nil {
		t.Skipf("no sleep here: %v", err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	identity, err := identityOf(other.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	identity.Start--
	directory := t.TempDir()
	content, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, runRecord), content, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := EndLeftover(directory); err != nil {
		t.Fatalf("the sweep reads %v", err)
	}

	if !alive(other.Process.Pid) {
		t.Error("a process the record does not name was killed")
	}
	if _, err := os.Stat(filepath.Join(directory, runRecord)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record stayed: %v", err)
	}
}

func TestAnUnreadableRecordIsDropped(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, runRecord), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := EndLeftover(directory); err == nil {
		t.Error("an unreadable record read as nothing")
	}
	if _, err := os.Stat(filepath.Join(directory, runRecord)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the record stayed: %v", err)
	}
}
