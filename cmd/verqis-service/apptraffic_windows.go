package main

import (
	"os"
	"path/filepath"
	"strings"

	"verqis-service/internal/zapret"
)

// ownProgram hides the service, whose sockets carry the tunnel itself, and the
// DPI engine it runs. The client hides itself.
func ownProgram(path string) bool {
	if executable, err := os.Executable(); err == nil && strings.EqualFold(path, executable) {
		return true
	}
	directory, err := zapret.Directory()
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(strings.ToLower(directory), strings.ToLower(path))
	return err == nil && !strings.HasPrefix(relative, "..")
}
