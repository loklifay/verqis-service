package winsvc

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"verqis-service/internal/jsonstore"
	"verqis-service/internal/logging"
)

// clientRecordName is where `install` writes down the directory it ran from.
const clientRecordName = "client.json"

type clientRecord struct {
	Directory string `json:"directory"`
}

// ClientDirectory is where the window and the console are: beside [service] as
// the MSI lays them out, and where `install` ran from for a service the
// window's button installed, which copies the service alone.
func ClientDirectory(service string) string {
	root, err := DataRoot()
	if err != nil {
		return filepath.Dir(service)
	}
	return clientDirectoryIn(filepath.Join(root, clientRecordName), service)
}

func clientDirectoryIn(record, service string) string {
	kept, err := jsonstore.Read[clientRecord](record)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		logging.Printf("install: %v; the client is looked for beside the service", err)
	}
	if err != nil || kept.Directory == "" {
		return filepath.Dir(service)
	}
	return kept.Directory
}

// recordClientDirectoryIn is for `install` alone: it runs elevated, from a
// directory it has closed to everybody else, which the record then names.
func recordClientDirectoryIn(root, directory string) error {
	return jsonstore.Save(filepath.Join(root, clientRecordName), clientRecord{Directory: directory})
}

func recordedClientDirectoryIn(root string) (string, bool) {
	kept, err := jsonstore.Read[clientRecord](filepath.Join(root, clientRecordName))
	if err != nil || kept.Directory == "" {
		return "", false
	}
	return kept.Directory, true
}

// ForgetClientDirectory puts the client back beside the service, as the MSI
// that takes over from a button's install lays it.
func ForgetClientDirectory() error {
	root, err := DataRoot()
	if err != nil {
		return err
	}
	return forgetClientDirectoryIn(root)
}

func forgetClientDirectoryIn(root string) error {
	if err := os.Remove(filepath.Join(root, clientRecordName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
