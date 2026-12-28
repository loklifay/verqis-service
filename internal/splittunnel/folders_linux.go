package splittunnel

import (
	"io/fs"
	"path/filepath"
)

// countPrograms counts the executable files under [folder] for the screen only.
func countPrograms(folder string) int {
	programs := 0
	_ = filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return nil
		}
		information, err := entry.Info()
		if err == nil && information.Mode().Perm()&0o111 != 0 {
			programs++
		}
		return nil
	})
	return programs
}
