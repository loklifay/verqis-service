package geostore

import (
	"path/filepath"

	"verqis-service/internal/dataroot"
)

// Directory is `geo` inside the service's hardened data root, not beside the
// executable an upgrade replaces.
func Directory() (string, error) {
	root, err := dataroot.Root()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "geo"), nil
}

// TablePath names one table in [Directory], or "" when the directory is unknown,
// which readers treat as no tables.
func TablePath(name string) string {
	directory, err := Directory()
	if err != nil {
		return ""
	}
	return filepath.Join(directory, name)
}
