package main

import (
	"bufio"
	"os"
	"strings"

	"verqis-service/internal/update"
)

// osRelease is the distribution's own name for itself.
func osRelease() string {
	file, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if value, found := strings.CutPrefix(scanner.Text(), "PRETTY_NAME="); found {
			return strings.Trim(value, `"`)
		}
	}
	return "Linux"
}

// installLogDirectory is empty: the Linux service installs nothing itself.
func installLogDirectory() string { return "" }

// nativeMachine is the build's: Linux runs no service under emulation.
func nativeMachine() string { return update.Architecture() }

// serviceStartType reads the enablement systemd keeps as a link, in the words the
// Windows service uses.
func serviceStartType() string {
	if _, err := os.Lstat("/etc/systemd/system/multi-user.target.wants/" + unitName); err == nil {
		return "automatic"
	}
	return "manual"
}
