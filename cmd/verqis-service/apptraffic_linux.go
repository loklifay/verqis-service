package main

import "os"

// ownProgram hides the service, whose sockets carry the tunnel itself.
// The client hides itself.
func ownProgram(path string) bool {
	executable, err := os.Executable()
	return err == nil && path == executable
}
