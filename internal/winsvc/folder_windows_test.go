package winsvc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectInstallDirectoryRefusesAFolderThisAccountMayWrite(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "verqis-service.exe"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := ProtectInstallDirectory(directory)
	if !errors.Is(err, ErrFolderExposed) {
		t.Fatalf("ProtectInstallDirectory(%s) = %v, want ErrFolderExposed", directory, err)
	}
}

func TestExposureNamesWhatOpensTheFolder(t *testing.T) {
	directory := t.TempDir()

	opening, err := exposure(directory)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(opening, directory) {
		t.Fatalf("exposure(%s) = %q, want the folder itself named", directory, opening)
	}
}

func TestExposureFindsNothingInASystemDirectory(t *testing.T) {
	directory := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc")

	opening, err := exposure(directory)
	if err != nil {
		t.Fatal(err)
	}
	if opening != "" {
		t.Fatalf("exposure(%s) = %q, want nothing", directory, opening)
	}
}
