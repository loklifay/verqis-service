package winsvc

import (
	"os"
	"path/filepath"
	"testing"

	"verqis-service/internal/jsonstore"
)

var installedService = filepath.Join(`C:\Program Files`, "Verqis", "Service", "verqis-service.exe")

func TestTheClientIsBesideTheServiceTheMsiInstalled(t *testing.T) {
	record := filepath.Join(t.TempDir(), clientRecordName)

	if directory := clientDirectoryIn(record, installedService); directory != filepath.Dir(installedService) {
		t.Errorf("directory = %q, want the service's own", directory)
	}
}

func TestTheClientIsWhereTheButtonInstalledFrom(t *testing.T) {
	record := filepath.Join(t.TempDir(), clientRecordName)
	portable := filepath.Join(`D:\Tools`, "Verqis")
	if err := jsonstore.Save(record, clientRecord{Directory: portable}); err != nil {
		t.Fatalf("the record was not written: %v", err)
	}

	if directory := clientDirectoryIn(record, installedService); directory != portable {
		t.Errorf("directory = %q, want the one install ran from", directory)
	}
}

func TestATornClientRecordFallsBackBesideTheService(t *testing.T) {
	record := filepath.Join(t.TempDir(), clientRecordName)
	if err := os.WriteFile(record, []byte(`{"directory":`), 0o600); err != nil {
		t.Fatalf("the torn record was not written: %v", err)
	}

	if directory := clientDirectoryIn(record, installedService); directory != filepath.Dir(installedService) {
		t.Errorf("directory = %q, want the service's own", directory)
	}
}
