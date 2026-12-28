package main

import (
	"debug/pe"
	"fmt"

	"golang.org/x/sys/windows"

	"verqis-service/internal/update"
	"verqis-service/internal/winsvc"
)

func serviceStartType() string { return winsvc.ManagerStartType() }

// installLogDirectory is where the installs this service started left their logs.
func installLogDirectory() string {
	directory, err := update.InstallLogDirectory()
	if err != nil {
		return ""
	}
	return directory
}

func osRelease() string {
	version := windows.RtlGetVersion()
	return fmt.Sprintf("Windows %d.%d.%d",
		version.MajorVersion, version.MinorVersion, version.BuildNumber)
}

// nativeMachine asks the OS: an emulated process otherwise sees its build
// architecture.
func nativeMachine() string {
	var process, native uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native); err != nil {
		return ""
	}
	switch native {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x64"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86"
	}
	return fmt.Sprintf("0x%04x", native)
}
