package zapret

import (
	"path/filepath"

	"verqis-service/internal/dataroot"
)

// Directory is the component's place under the service's data root, closed to
// everyone but root.
func Directory() (string, error) {
	root, err := dataroot.Root()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "zapret2"), nil
}

// RemoveDriver has nothing to do on Linux: the queue is the kernel's own.
func RemoveDriver(string) error { return nil }
